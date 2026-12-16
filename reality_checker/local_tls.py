import asyncio
import functools
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

from .geo_traceroute import save_json

_NAME_MISMATCH_CODES = (62, 64)  # OpenSSL X509_V_ERR_HOSTNAME_MISMATCH, X509_V_ERR_IP_ADDRESS_MISMATCH
_SSL_CTRL_GET_NEGOTIATED_GROUP = 134


@functools.lru_cache(maxsize=1)
def _load_openssl():
    """Return loaded (libssl, libcrypto) CDLL handles matching Python's _ssl module."""
    import ctypes
    import ctypes.util
    import sys

    def load_first(candidates):
        for candidate in candidates:
            if not candidate:
                continue
            try:
                return ctypes.CDLL(str(candidate))
            except OSError:
                continue
        return None

    ssl_candidates, crypto_candidates = [], []
    ssl_file = getattr(sys.modules.get("_ssl"), "__file__", None)
    if ssl_file:
        dll_dir = Path(ssl_file).resolve().parent
        pattern = ("libssl*.dll", "libcrypto*.dll") if sys.platform == "win32" else ("libssl*", "libcrypto*")
        ssl_candidates.extend(sorted(dll_dir.glob(pattern[0])))
        crypto_candidates.extend(sorted(dll_dir.glob(pattern[1])))
    if sys.platform != "win32":
        try:
            maps = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            maps = ""
        for line in maps.splitlines():
            path = line.split()[-1] if line.split() else ""
            if "/libssl" in path and path not in ssl_candidates:
                ssl_candidates.append(path)
            elif "/libcrypto" in path and path not in crypto_candidates:
                crypto_candidates.append(path)
    ssl_candidates.extend((ctypes.util.find_library("ssl"), "libssl.so.3", "libssl.so.1.1", "libssl.dylib", "libssl-3.dll"))
    crypto_candidates.extend((ctypes.util.find_library("crypto"), "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib", "libcrypto-3.dll"))
    libssl = load_first(ssl_candidates)
    libcrypto = load_first(crypto_candidates)
    if libssl is not None:
        if hasattr(libssl, "SSL_get0_group_name"):
            libssl.SSL_get0_group_name.argtypes = [ctypes.c_void_p]
            libssl.SSL_get0_group_name.restype = ctypes.c_char_p
        if hasattr(libssl, "SSL_ctrl"):
            libssl.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
            libssl.SSL_ctrl.restype = ctypes.c_long
    if libcrypto is not None and hasattr(libcrypto, "OBJ_nid2sn"):
        libcrypto.OBJ_nid2sn.argtypes = [ctypes.c_int]
        libcrypto.OBJ_nid2sn.restype = ctypes.c_char_p
    return libssl, libcrypto


def _openssl_group(tls):
    """Extract the negotiated TLS key-exchange group name from OpenSSL via ctypes."""
    import ctypes
    import sys

    sslobj = getattr(tls, "_sslobj", None)
    if sslobj is None:
        return None
    try:
        libssl, libcrypto = _load_openssl()
        if libssl is None:
            return None
        ptr_size = ctypes.sizeof(ctypes.c_void_p)
        count = sys.getsizeof(sslobj) // ptr_size
        ptrs = (ctypes.c_void_p * count).from_address(id(sslobj))
        ctx_id = id(sslobj.context)
        ssl_ptr = next((ptrs[i - 1] for i in range(2, count) if ptrs[i] == ctx_id), None)
        if not ssl_ptr:
            return None
        if hasattr(libssl, "SSL_get0_group_name"):
            name = libssl.SSL_get0_group_name(ssl_ptr)
            if name:
                return name.decode("ascii", "replace")
        obj_nid2sn = getattr(libcrypto, "OBJ_nid2sn", None) or getattr(libssl, "OBJ_nid2sn", None)
        if hasattr(libssl, "SSL_ctrl") and obj_nid2sn is not None:
            nid = libssl.SSL_ctrl(ssl_ptr, _SSL_CTRL_GET_NEGOTIATED_GROUP, 0, None)
            if nid > 0:
                name = obj_nid2sn(nid)
                if name:
                    return name.decode("ascii", "replace")
    except (OSError, AttributeError, ValueError, TypeError):
        return None
    return None


def _negotiated_group(tls):
    """Return the negotiated TLS key-exchange group name across Python versions."""
    if hasattr(tls, "group"):
        return tls.group()
    return _openssl_group(tls)


def _self_signed(der):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

    try:
        cert = x509.load_der_x509_certificate(der)
        if cert.subject != cert.issuer:
            return False
        cert.verify_directly_issued_by(cert)
        return True
    except InvalidSignature:
        return False
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None


def service_host(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        host = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if (len(host) > 253 or re.fullmatch(r"[0-9.]+", host)
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split("."))):
            raise ValueError("Expected one hostname or IP address") from None
        return host


async def connect_service(host, port, timeout):
    loop = asyncio.get_running_loop()
    addresses = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addresses:
        raise OSError("No address found")
    deadline = loop.time() + timeout
    for i, (family, kind, proto, _, address) in enumerate(addresses):
        sock = socket.socket(family, kind, proto)
        sock.setblocking(False)
        start = loop.time()
        try:
            budget = (deadline - start) / (len(addresses) - i)
            await asyncio.wait_for(loop.sock_connect(sock, address), budget)
            return sock, loop.time() - start
        except (OSError, asyncio.TimeoutError):
            sock.close()
            if i == len(addresses) - 1:
                raise
        except BaseException:
            sock.close()
            raise


def _observed_names(der):
    from cryptography import x509

    leaf = x509.load_der_x509_certificate(der)
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = []
    except (x509.DuplicateExtension, x509.UnsupportedGeneralNameType) as exc:
        raise ValueError(f"Invalid certificate extensions: {exc}") from exc
    return {
        "SAN": ", ".join(str(entry.value) for entry in san
                         if isinstance(entry.value, (str, ipaddress.IPv4Address, ipaddress.IPv6Address))),
        "DNS SAN": [entry.value for entry in san if isinstance(entry, x509.DNSName)],
        "CN": ", ".join(a.value for a in leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)),
        "Issuer": ", ".join(a.value for a in leaf.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)),
    }


async def local_tls(host, port, cafile, timeout, server_name=None, *, tls13=False):
    context = ssl.create_default_context(cafile=cafile)
    return await _handshake(host, port, timeout, server_name or host, tls13, context)


async def _handshake(host, port, timeout, identity, tls13, context):
    if tls13:
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2", "http/1.1"])
    loop = asyncio.get_running_loop()
    sock, elapsed = await asyncio.wait_for(connect_service(host, port, timeout), timeout)
    try:
        peer = sock.getpeername()[0]
        connected = loop.time()
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(sock=sock, ssl=context, server_hostname=identity),
            timeout,
        )
    except BaseException as exc:
        sock.close()
        if isinstance(exc, ssl.SSLCertVerificationError):
            exc.peer_ip = peer
        raise
    try:
        ready = loop.time()
        tls = writer.get_extra_info("ssl_object")
        der = tls.getpeercert(binary_form=True)
        result = {
            "Peer IP": writer.get_extra_info("peername")[0],
            "TCP connect (ms)": round(elapsed * 1000, 3),
            "TLS handshake (ms)": round((ready - connected) * 1000, 3),
            "TLS version": tls.version(),
            "ALPN": tls.selected_alpn_protocol(),
            "Cipher": tls.cipher()[0],
            "Key exchange": _negotiated_group(tls),
            "SHA256": hashlib.sha256(der).hexdigest(),
            "self_signed": _self_signed(der),
        }
        if context.verify_mode == ssl.CERT_NONE:
            return {**result, "Chain and hostname": "Unverified retry", **_observed_names(der)}
        cert = tls.getpeercert()
        return {
            **result, "Chain and hostname": "Verified",
            "SAN": ", ".join(name for _, name in cert.get("subjectAltName", ())),
            "DNS SAN": [name for kind, name in cert.get("subjectAltName", ()) if kind == "DNS"],
            "CN": ", ".join(v for group in cert.get("subject", ()) for k, v in group if k == "commonName"),
            "Expires": cert.get("notAfter"),
        }
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), min(timeout, 1))
        except ssl.SSLError as exc:
            if getattr(exc, "reason", "") == "APPLICATION_DATA_AFTER_CLOSE_NOTIFY":
                result["trailing_app_data"] = True
            else:
                writer.transport.abort()
        except (asyncio.TimeoutError, OSError):
            writer.transport.abort()


def cache_path(host, identity, port):
    cache_id = host if identity == host else f"{host}\0{identity}"
    key = "localhost" if cache_id == "localhost" else hashlib.sha256(cache_id.encode()).hexdigest()
    return Path.home() / ".reality" / f"{key}-{port}.json"


def read_cache(cache, host, identity, port):
    data = json.loads(cache.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("Port") != port or data.get("Host", "localhost") != host
            or data.get("Server name", host) != identity):
        raise ValueError("Cache identity mismatch")
    if not isinstance(data.get("TLS"), dict):
        raise ValueError("Invalid local TLS cache")
    return data


def service_report(target, port, cafile, timeout, offline, server_name=None, *, tls13=False,
                   observe_mismatch=False, observe_untrusted=False):
    host = service_host(target)
    identity = dns_identity(server_name) if server_name is not None else host
    cache = cache_path(host, identity, port)
    if offline:
        data = read_cache(cache, host, identity, port)
    else:
        data = {"Host": host, "Server name": identity, "Port": port, "Checked UTC": datetime.now(timezone.utc).isoformat(),
                "Trust": str(cafile) if cafile else "System", "TLS": {}}
        try:
            data["TLS"] = asyncio.run(local_tls(host, port, cafile, timeout, server_name=identity, **({'tls13': True} if tls13 else {})))
        except asyncio.TimeoutError:
            data["Error"] = "Connection or handshake timed out"
        except ssl.SSLCertVerificationError as exc:
            data["Error"] = str(exc)
            data["Verification code"] = exc.verify_code
            if observe_untrusted or (observe_mismatch and exc.verify_code in _NAME_MISMATCH_CODES):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                try:
                    data["TLS"] = asyncio.run(_handshake(getattr(exc, "peer_ip", host), port, timeout,
                                                         identity, tls13, context))
                except (OSError, ValueError, TypeError) as retry:
                    data["Observation error"] = str(retry) or "Observation timed out"
        except OSError as exc:
            data["Error"] = str(exc)
        save_json(cache, data)
    tls = data.pop("TLS")
    data["Source"] = "Cached" if offline else "Live"
    return {"Localhost" if host == "localhost" else "Service": data, "TLS": tls}


def dns_identity(value):
    name = service_host(value)
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("SNI requires a DNS name")


def compatible_tls(tls):
    return tls.get("TLS version") == "TLSv1.3" and tls.get("ALPN") == "h2"


async def probe_sni_candidates(rows, target, port, cafile, timeout, on_progress=None):
    from .batch import collect_results

    limit = asyncio.Semaphore(32)

    async def probe(row):
        local = row.get("affinity")
        try:
            name = dns_identity(row["domain"])
            host, dest_port = (str(target), port) if local else (name, 443)
            async with limit:
                tls = await local_tls(host, dest_port, cafile, timeout, server_name=name)
        except (OSError, asyncio.TimeoutError, ValueError):
            return None
        if not compatible_tls(tls) or tls.get("Chain and hostname") != "Verified":
            return None
        if not local and tls.get("Peer IP") == str(target):
            local = "IP"
        return {"Server name": name, "Scope": local or "External", "Port": dest_port,
                "ASN": row.get("asn"), "Country": row.get("country_code"), "Type": row.get("hosting_type"),
                **{k: tls.get(k) for k in ("Peer IP", "TLS version", "ALPN", "Key exchange",
                                           "TCP connect (ms)", "TLS handshake (ms)", "Chain and hostname")}}

    matches = []
    completed = 0
    for local in (True, False):
        group = [r for r in rows if bool(r.get("affinity")) == local]
        if not group:
            continue

        def update(done, total, hits, item):
            on_progress(completed + done, len(rows), len(matches) + hits, item)

        results = await collect_results(group, probe, update if on_progress else None, label=lambda r: r["domain"])
        matches.extend(row for row in results if row)
        completed += len(group)
    return sorted(matches, key=lambda r: (("IP", "/24", "External").index(r["Scope"]),
                                         r["TLS handshake (ms)"] is None, r["TLS handshake (ms)"]))


def saved_names(path, port):
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json" or text.lstrip().startswith(("[", "{")):
        items = json.loads(text)
        if isinstance(items, dict):
            items = items.get("domains")
        if not isinstance(items, list):
            raise ValueError("Expected a JSON array of domain names")
    else:
        items = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    names = {}
    for item in items:
        if not isinstance(item, str):
            raise ValueError("Expected a domain name string")
        name = item.strip()
        if name.count(":") == 1:
            name = name.removesuffix(f":{port}")
        names[dns_identity(name)] = None
    if not names:
        raise ValueError("No domain names in SNI file")
    return names


async def probe_tls(target, port, sni_list, timeout=2.0):
    results = []
    for name in sni_list:
        try:
            data = await asyncio.to_thread(service_report, target, port, None, timeout, False, name,
                                           tls13=True, observe_untrusted=True)
            service = data.get("Service") or data.get("Localhost", {})
            tls = data.get("TLS", {})
            verified = not service.get("Error") and tls.get("Chain and hostname") == "Verified"
            results.append(({"Port": port, "SNI": name, "TLS": tls.get("TLS version"), "ALPN": tls.get("ALPN"),
                             "Key Exchange": tls.get("Key exchange"), "TCP RTT (ms)": tls.get("TCP connect (ms)"),
                             "TLS RTT (ms)": tls.get("TLS handshake (ms)")} if verified else None,
                            {"Port": port, "Probed SNI": name,
                             "Actual Cert SAN / CN": " / ".join(filter(None, (tls.get("SAN"), tls.get("CN")))),
                             "TLS": tls.get("TLS version"), "ALPN": tls.get("ALPN"),
                             "Key Exchange": tls.get("Key exchange"),
                             "TCP RTT (ms)": tls.get("TCP connect (ms)"),
                             "TLS RTT (ms)": tls.get("TLS handshake (ms)"),
                             "SHA256": tls.get("SHA256"), "Self-Signed": bool(tls.get("self_signed")),
                             "Issuer": tls.get("Issuer"),
                             "Trust": "Trusted" if verified else tls.get("Chain and hostname")}
                            if tls.get("TLS version") else None))
        except (OSError, ValueError, TimeoutError, ssl.SSLError) as exc:
            results.append((None, None))
    return results


async def live_matrix(target, ports, sni_file=None, sni=None, known_sni=False, sni_db=None,
                      timeout=2.0, concurrency=48, on_progress=None):
    from .port_check import check_listeners, LOCAL_HOSTS
    from .sni_db import cached_profiles

    host = service_host(target)
    if sni_file:
        names = list(saved_names(sni_file, ports[0]))
    else:
        names = []
    if sni:
        names.append(dns_identity(sni))
    if known_sni:
        names.extend(dns_identity(n) for n in cached_profiles(host, sni_db))
    names = list(dict.fromkeys(names or [host]))
    addresses = ("127.0.0.1", "::1") if host == "localhost" else (host,)
    rows = []
    for address in addresses:
        rows.extend(await check_listeners(address, ports))
    opened = list(dict.fromkeys(row["port"] for row in rows))
    jobs = [(port, name) for port in opened for name in (*names, host)]
    semaphore = asyncio.Semaphore(concurrency)
    matches, observed = [], []
    async def probe(job):
        async with semaphore:
            return await probe_tls(host, job[0], [job[1]], timeout)
    done = 0
    for batch in await asyncio.gather(*(probe(job) for job in jobs)):
        for match, observation in batch:
            if match:
                matches.append(match)
            if observation:
                observation["Host"] = host
                observed.append(observation)
        done += 1
        if on_progress:
            on_progress(done, len(jobs), len(matches), batch)
    observed = _group_observations(observed)
    unique = {(row["Host"], row["Port"], row.get("SHA256") or row.get("SAN")) for row in observed}
    return {"Batch": {"Source": "Live", "Target": host, "Ports checked": len(ports),
                      "Open TCP ports": opened, "Total probes": len(jobs), "Matched": len(matches),
                      "Unique certs observed": len(unique)},
            "Matches": matches, "Observed": observed,
            "Open ports": [{**row, "Banner": row.get("Banner")} for row in rows]}


def cached_matrix(target, ports, sni_file=None, sni=None, known_sni=False, sni_db=None):
    from .sni_db import cached_profiles

    host = service_host(target)
    names = {host: None}
    if sni:
        names[dns_identity(sni)] = None
    if known_sni:
        names.update(dict.fromkeys(dns_identity(name) for name in cached_profiles(host, sni_db)))
    matches, observations, opened = [], [], []
    summary = {"Source": "Cached", "Target": host, "Ports checked": len(ports),
               "Open TCP ports": opened, "Total probes": 0, "Missing": 0, "Invalid": 0,
               "Unique certs observed": 0, "Without fingerprint": 0}
    for port in ports:
        seen = set()
        identities = names | saved_names(sni_file, port) if sni_file else names
        for name in identities:
            try:
                data = read_cache(cache_path(host, name, port), host, name, port)
            except FileNotFoundError:
                summary["Missing"] += 1
                continue
            except (OSError, ValueError, RecursionError):
                summary["Invalid"] += 1
                continue
            tls = data["TLS"]
            labels = ("TLS version", "ALPN", "Key exchange", "SAN", "CN", "SHA256")
            timings = ("TCP connect (ms)", "TLS handshake (ms)")
            if (any(v is not None and (not isinstance(v, str) or (v and not v.isprintable()))
                    for v in map(tls.get, labels))
                    or any(v is not None and (type(v) not in (int, float) or not 0 <= v < math.inf)
                           for v in map(tls.get, timings))):
                summary["Invalid"] += 1
                continue
            summary["Total probes"] += 1
            if not tls.get("TLS version"):
                continue
            if port not in opened:
                opened.append(port)
            fields = {"TLS": tls["TLS version"], "ALPN": tls.get("ALPN")}
            rtt = tls.get("TLS handshake (ms)")
            if "Error" not in data and tls.get("Chain and hostname") == "Verified":
                matches.append({"Port": port, "SNI": name, **fields, "Key Exchange": tls.get("Key exchange"),
                                "TCP RTT (ms)": tls.get("TCP connect (ms)"), "TLS RTT (ms)": rtt})
            fingerprint = (tls.get("SHA256") or "").lower()
            if not re.fullmatch("[0-9a-f]{64}", fingerprint):
                fingerprint = None
            actual = " / ".join(dict.fromkeys(filter(None, (tls.get("SAN"), tls.get("CN")))))
            if fingerprint:
                seen.add(fingerprint)
            else:
                summary["Without fingerprint"] += 1
            observations.append({"Host": host, "Port": port, "Probed SNI": name, "Actual Cert SAN / CN": actual,
                             **fields, "TLS RTT (ms)": rtt, "SHA256": fingerprint,
                             "SAN": tls.get("SAN"), "CN": tls.get("CN"),
                             "Trust": tls.get("Chain and hostname"),
                             "Self-Signed": bool(tls.get("self_signed"))})
        summary["Unique certs observed"] += len(seen)
    summary["Matched"] = len(matches)
    return {"Batch": summary, "Matches": matches, "Observed": _group_observations(observations)}


def _group_observations(rows):
    groups = {}
    for row in rows:
        key = (row.get("Host"), row.get("Port"), row.get("SHA256") or row.get("SAN"))
        if not key[2]:
            continue
        group = groups.get(key)
        if group is None:
            group = {**row, "Probe count": 0, "ALPNs": []}
            groups[key] = group
        group["Probe count"] += 1
        if row.get("ALPN") and row["ALPN"] not in group["ALPNs"]:
            group["ALPNs"].append(row["ALPN"])
    for group in groups.values():
        group["ALPNs"] = ", ".join(group["ALPNs"])
    return list(groups.values())


def cached_batch(target, port, sni_file=None, with_subnet=False, sni=None):
    summary = {"Source": "Cached", "Port": port, "Missing": 0, "Invalid": 0, "Failed": 0, "Incompatible": 0}
    if sni_file:
        if sni or with_subnet or "/" in target:
            raise ValueError("--sni-file requires one target without --sni or --with-subnet")
        host = service_host(target)
        names = saved_names(sni_file, port)
        entries = ((host, name) for name in names)
        summary.update(Target=host, Total=len(names))
    else:
        if with_subnet:
            target = str(ipaddress.IPv4Address(target))
            summary["Target"] = target
        network = ipaddress.ip_network(f"{target}/24" if with_subnet else target, strict=False)
        if network.num_addresses > 256 or port != 443:
            raise ValueError("Expected at most 256 addresses on port 443")
        identity = dns_identity(sni) if sni else None
        entries = ((str(address), identity or str(address)) for address in network)
        summary.update(Network=str(network), Total=network.num_addresses)

    rows = []
    for host, name in entries:
        try:
            data = read_cache(cache_path(host, name, port), host, name, port)
        except FileNotFoundError:
            status = "Missing"
        except (OSError, ValueError, RecursionError):
            status = "Invalid"
        else:
            tls = data["TLS"]
            elapsed = tls.get("TCP connect (ms)")
            labels = (data.get("Checked UTC"), tls.get("Key exchange"), tls.get("ALPN"))
            if "Error" in data:
                status = "Failed"
            elif (any(v is not None and (not isinstance(v, str) or not v.isprintable()) for v in labels)
                  or (elapsed is not None and (type(elapsed) not in (int, float) or elapsed < 0
                                               or isinstance(elapsed, float) and not math.isfinite(elapsed)))):
                status = "Invalid"
            elif (tls.get("Chain and hostname") != "Verified" or tls.get("TLS version") != "TLSv1.3"
                  or (sni_file and tls.get("ALPN") != "h2")):
                status = "Incompatible"
            else:
                status = "Matched"
                rows.append({"Host": host, "Server name": name, "Checked UTC": data.get("Checked UTC"),
                             "TLS version": tls["TLS version"], "ALPN": tls.get("ALPN"),
                             "Key exchange": tls.get("Key exchange"), "TCP connect (ms)": elapsed})
        if status != "Matched":
            summary[status] += 1
        if with_subnet and host == target:
            summary["Target status"] = status
    summary["Matched"] = len(rows)
    return {"Batch": summary, "Matches": rows}


async def live_batch(target, port, sni_file=None, with_subnet=False, sni=None,
                     timeout=2.0, concurrency=32, cafile=None, on_progress=None):
    from .batch import collect_results
    from .geo_traceroute import save_json

    if sni_file:
        if sni or with_subnet or "/" in target:
            raise ValueError("--sni-file requires one target without --sni or --with-subnet")
        host = service_host(target)
        entries = [(host, name) for name in saved_names(sni_file, port)]
        summary = {"Source": "Live", "Port": port, "Target": host, "Total": len(entries),
                   "Missing": 0, "Invalid": 0, "Failed": 0, "Incompatible": 0, "Matched": 0}
    else:
        if with_subnet:
            target = str(ipaddress.IPv4Address(target))
        network = ipaddress.ip_network(f"{target}/24" if with_subnet else target, strict=False)
        if network.version != 4 or network.num_addresses > 256:
            raise ValueError("Expected an IPv4 /24 or smaller")
        identity = dns_identity(sni) if sni else None
        entries = [(str(address), identity or str(address)) for address in network]
        summary = {"Source": "Live", "Port": port, "Network": str(network), "Total": len(entries),
                   "Missing": 0, "Invalid": 0, "Failed": 0, "Incompatible": 0, "Matched": 0}
        if with_subnet:
            summary["Target"] = str(ipaddress.ip_address(target))

    limit = asyncio.Semaphore(concurrency)

    async def probe(entry):
        host, name = entry
        data = {"Host": host, "Server name": name, "Port": port,
                "Checked UTC": datetime.now(timezone.utc).isoformat(),
                "Trust": str(cafile) if cafile else "System", "TLS": {}}
        async with limit:
            try:
                data["TLS"] = await local_tls(host, port, cafile, timeout, server_name=name)
            except asyncio.TimeoutError:
                data["Error"] = "Connection or handshake timed out"
            except (OSError, ssl.SSLError) as exc:
                data["Error"] = str(exc)
        save_json(cache_path(host, name, port), data)
        tls = data["TLS"]
        if "Error" in data:
            return None, "Failed"
        if not compatible_tls(tls):
            return None, "Incompatible"
        return {"Host": host, "Server name": name, "Checked UTC": data["Checked UTC"],
                "TLS version": tls["TLS version"], "ALPN": tls["ALPN"],
                "Key exchange": tls.get("Key exchange"), "TCP connect (ms)": tls.get("TCP connect (ms)")}, "Matched"

    results = await collect_results(entries, probe, on_progress, lambda result: result[0],
                                    lambda entry: entry[1] if sni_file else entry[0])
    rows = []
    for (host, _), (row, status) in zip(entries, results):
        if with_subnet and host == target:
            summary["Target status"] = status
        summary[status] += 1
        if row:
            rows.append(row)
    summary["Matched"] = len(rows)
    return {"Batch": summary, "Matches": rows}
