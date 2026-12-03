"""Single source of truth for flow -> feature vector. Used by training + all workers + API."""

from __future__ import annotations

import math
import zlib
from collections import Counter
from collections.abc import Mapping
from typing import Any

import numpy as np
import numpy.typing as npt

FEATURE_COLUMNS: list[str] = [
    # Basic
    "duration",
    "packets",
    "bytes",
    "packets_per_sec",
    "bytes_per_sec",
    # Ports
    "src_port",
    "dst_port",
    "is_ephemeral_src",
    "is_ephemeral_dst",
    "is_well_known_src",
    "is_well_known_dst",
    # Protocol
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
    # Flags (Zeek)
    "conn_state_S0",
    "conn_state_S1",
    "conn_state_S2",
    "conn_state_S3",
    "conn_state_RSTO",
    "conn_state_RSTR",
    "conn_state_RSTOS0",
    "conn_state_RSTRH",
    "conn_state_SH",
    "conn_state_OTH",
    # TLS (Zeek ssl)
    "has_ssl",
    "ssl_version",
    "ssl_cipher",
    "ssl_ja3",
    "ssl_ja3s",
    "ssl_sni_entropy",
    "ssl_cert_valid",
    "ssl_cert_self_signed",
    "ssl_cert_expired",
    # DNS (Zeek dns)
    "has_dns",
    "dns_query_len",
    "dns_query_entropy",
    "dns_rcode",
    "dns_qtype",
    "dns_is_tunneling",
    # HTTP (Zeek http)
    "has_http",
    "http_method",
    "http_status",
    "http_uri_len",
    "http_uri_entropy",
    "http_user_agent_entropy",
    "http_host_entropy",
    # Behavioral (computed over windows)
    "flows_last_5min",
    "bytes_last_5min",
    "unique_dst_ports_5min",
    "unique_dst_ips_5min",
    "failed_conn_ratio_5min",
    "avg_packet_size_5min",
]

CATEGORICAL_COLUMNS: list[str] = [
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
    "conn_state_S0",
    "conn_state_S1",
    "conn_state_S2",
    "conn_state_S3",
    "conn_state_RSTO",
    "conn_state_RSTR",
    "conn_state_RSTOS0",
    "conn_state_RSTRH",
    "conn_state_SH",
    "conn_state_OTH",
    "http_method",
    "dns_qtype",
    "ssl_version",
    "ssl_cipher",
]

NUMERIC_COLUMNS: list[str] = [c for c in FEATURE_COLUMNS if c not in CATEGORICAL_COLUMNS]

_HTTP_METHODS: dict[str, float] = {
    "GET": 1.0,
    "POST": 2.0,
    "PUT": 3.0,
    "DELETE": 4.0,
    "HEAD": 5.0,
    "OPTIONS": 6.0,
    "PATCH": 7.0,
    "CONNECT": 8.0,
}

_DNS_QTYPES: dict[str, float] = {
    "A": 1.0,
    "NS": 2.0,
    "CNAME": 5.0,
    "SOA": 6.0,
    "PTR": 12.0,
    "MX": 15.0,
    "TXT": 16.0,
    "AAAA": 28.0,
    "SRV": 33.0,
    "ANY": 255.0,
}

_SSL_VERSIONS: dict[str, float] = {
    "TLSv10": 1.0,
    "TLSv11": 2.0,
    "TLSv12": 3.0,
    "TLSv13": 4.0,
    "SSLv3": 0.5,
}


def _to_float(val: Any, default: float = 0.0) -> float:
    if val is None or isinstance(val, bool):
        return float(val) if isinstance(val, bool) else default
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        try:
            return float(val)
        except ValueError:
            return default
    return default


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _hash_category(val: Any, known: Mapping[str, float] | None = None) -> float:
    if val is None:
        return 0.0
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    s = str(val).strip()
    if not s:
        return 0.0
    if known is not None and s in known:
        return known[s]
    return float((zlib.crc32(s.encode("utf-8")) % 1000) + 1)


def extract_features(
    flow: Mapping[str, Any], window_stats: Mapping[str, Any] | None = None
) -> npt.NDArray[np.float32]:
    """Extract normalized float32 feature vector from a single flow dict."""
    duration = max(0.0, _to_float(flow.get("duration")))
    packets = max(0.0, _to_float(flow.get("packets")))
    total_bytes = max(0.0, _to_float(flow.get("bytes")))
    denom = duration if duration > 1e-6 else 1.0
    packets_per_sec = packets / denom
    bytes_per_sec = total_bytes / denom

    src_port = int(_to_float(flow.get("src_port")))
    dst_port = int(_to_float(flow.get("dst_port")))
    is_ephemeral_src = 1.0 if src_port >= 49152 else 0.0
    is_ephemeral_dst = 1.0 if dst_port >= 49152 else 0.0
    is_well_known_src = 1.0 if 0 < src_port <= 1023 else 0.0
    is_well_known_dst = 1.0 if 0 < dst_port <= 1023 else 0.0

    proto = str(flow.get("proto", "")).lower()
    proto_tcp = 1.0 if proto == "tcp" else 0.0
    proto_udp = 1.0 if proto == "udp" else 0.0
    proto_icmp = 1.0 if proto in {"icmp", "icmpv6"} else 0.0

    conn_state = str(flow.get("conn_state", "")).upper()
    conn_states = ["S0", "S1", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "OTH"]
    conn_state_flags = [1.0 if conn_state == state else 0.0 for state in conn_states]

    ssl_raw = flow.get("ssl")
    ssl: Mapping[str, Any] = ssl_raw if isinstance(ssl_raw, Mapping) else flow
    has_ssl = 1.0 if (
        bool(flow.get("has_ssl"))
        or isinstance(ssl_raw, Mapping)
        or flow.get("ssl_version") is not None
        or flow.get("ja3") is not None
        or flow.get("ssl_ja3") is not None
    ) else 0.0
    ssl_version = _hash_category(ssl.get("version", ssl.get("ssl_version")), _SSL_VERSIONS)
    ssl_cipher = _hash_category(ssl.get("cipher", ssl.get("ssl_cipher")))
    ssl_ja3 = _hash_category(ssl.get("ja3", ssl.get("ssl_ja3")))
    ssl_ja3s = _hash_category(ssl.get("ja3s", ssl.get("ssl_ja3s")))
    sni = str(ssl.get("server_name", ssl.get("sni", "")) or "")
    ssl_sni_entropy = _shannon_entropy(sni)
    ssl_cert_valid = 1.0 if bool(ssl.get("cert_valid", ssl.get("ssl_cert_valid", False))) else 0.0
    ssl_cert_self_signed = (
        1.0 if bool(ssl.get("cert_self_signed", ssl.get("ssl_cert_self_signed", False))) else 0.0
    )
    ssl_cert_expired = (
        1.0 if bool(ssl.get("cert_expired", ssl.get("ssl_cert_expired", False))) else 0.0
    )

    dns_raw = flow.get("dns")
    dns: Mapping[str, Any] = dns_raw if isinstance(dns_raw, Mapping) else flow
    dns_query = str(dns.get("query", dns.get("dns_query", "")) or "")
    has_dns = 1.0 if (
        bool(flow.get("has_dns"))
        or isinstance(dns_raw, Mapping)
        or bool(dns_query)
        or dst_port == 53
    ) else 0.0
    dns_query_len = float(len(dns_query))
    dns_query_entropy = _shannon_entropy(dns_query)
    dns_rcode = _to_float(dns.get("rcode", dns.get("dns_rcode")))
    dns_qtype = _hash_category(dns.get("qtype_name", dns.get("dns_qtype")), _DNS_QTYPES)
    dns_is_tunneling = (
        1.0
        if (
            bool(dns.get("is_tunneling", dns.get("dns_is_tunneling", False)))
            or (dns_query_len > 50 and dns_query_entropy > 3.8)
        )
        else 0.0
    )

    http_raw = flow.get("http")
    http: Mapping[str, Any] = http_raw if isinstance(http_raw, Mapping) else flow
    http_uri = str(http.get("uri", http.get("http_uri", "")) or "")
    http_ua = str(http.get("user_agent", http.get("http_user_agent", "")) or "")
    http_host = str(http.get("host", http.get("http_host", "")) or "")
    has_http = 1.0 if (
        bool(flow.get("has_http"))
        or isinstance(http_raw, Mapping)
        or bool(http_uri)
        or http.get("method") is not None
        or http.get("http_method") is not None
    ) else 0.0
    http_method = _hash_category(http.get("method", http.get("http_method")), _HTTP_METHODS)
    http_status = _to_float(http.get("status_code", http.get("http_status")))
    http_uri_len = float(len(http_uri))
    http_uri_entropy = _shannon_entropy(http_uri)
    http_user_agent_entropy = _shannon_entropy(http_ua)
    http_host_entropy = _shannon_entropy(http_host)

    src_ip = str(flow.get("src_ip", ""))
    stats_source: Mapping[str, Any] = {}
    if window_stats is not None:
        per_ip = window_stats.get(src_ip)
        stats_source = per_ip if isinstance(per_ip, Mapping) else window_stats

    flows_last_5min = _to_float(stats_source.get("flows_last_5min", 1.0), 1.0)
    bytes_last_5min = _to_float(stats_source.get("bytes_last_5min", total_bytes), total_bytes)
    unique_dst_ports_5min = _to_float(stats_source.get("unique_dst_ports_5min", 1.0), 1.0)
    unique_dst_ips_5min = _to_float(stats_source.get("unique_dst_ips_5min", 1.0), 1.0)
    failed_conn_ratio_5min = _to_float(stats_source.get("failed_conn_ratio_5min", 0.0), 0.0)
    avg_packet_size_5min = _to_float(
        stats_source.get(
            "avg_packet_size_5min",
            total_bytes / packets if packets > 0 else 0.0,
        )
    )

    vector = [
        duration,
        packets,
        total_bytes,
        packets_per_sec,
        bytes_per_sec,
        float(src_port),
        float(dst_port),
        is_ephemeral_src,
        is_ephemeral_dst,
        is_well_known_src,
        is_well_known_dst,
        proto_tcp,
        proto_udp,
        proto_icmp,
        *conn_state_flags,
        has_ssl,
        ssl_version,
        ssl_cipher,
        ssl_ja3,
        ssl_ja3s,
        ssl_sni_entropy,
        ssl_cert_valid,
        ssl_cert_self_signed,
        ssl_cert_expired,
        has_dns,
        dns_query_len,
        dns_query_entropy,
        dns_rcode,
        dns_qtype,
        dns_is_tunneling,
        has_http,
        http_method,
        http_status,
        http_uri_len,
        http_uri_entropy,
        http_user_agent_entropy,
        http_host_entropy,
        flows_last_5min,
        bytes_last_5min,
        unique_dst_ports_5min,
        unique_dst_ips_5min,
        failed_conn_ratio_5min,
        avg_packet_size_5min,
    ]
    return np.asarray(vector, dtype=np.float32)


def extract_features_batch(
    flows: list[dict[str, Any]], window_stats: Mapping[str, Any] | None = None
) -> npt.NDArray[np.float32]:
    """Vectorized batch extraction. Returns shape (n_flows, n_features) float32."""
    if not flows:
        return np.zeros((0, len(FEATURE_COLUMNS)), dtype=np.float32)
    return np.vstack([extract_features(flow, window_stats) for flow in flows]).astype(np.float32)
