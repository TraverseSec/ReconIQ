from urllib.parse import urlparse
import ipaddress
import socket

try:
    from ipwhois import IPWhois
except ImportError:
    IPWhois = None

def enrich_artifact(artifact_type, value):
    if artifact_type == "URL":
        return enrich_url(value)

    if artifact_type == "IP Address":
        return enrich_ip(value)

    if artifact_type == "File Hash":
        return enrich_hash(value)

    if artifact_type == "Domain":
        return enrich_domain(value)

    return {
        "artifact_type": artifact_type,
        "value": value,
        "error": "Invalid artifact type",
    }

def enrich_ip(value):
    ip = ipaddress.ip_address(value)
    reverse_dns = lookup_reverse_dns(value)

    enrichment_result = {
        "artifact_type": "IP Address",
        "value": value,
        "version": ip.version,
        "is_private": ip.is_private,
        "is_global": ip.is_global,
        "reverse_dns": reverse_dns,
    }

    enrichment_result.update(lookup_ip_owner_details(value, ip, reverse_dns))

    return enrichment_result


def lookup_ip_owner_details(value, ip, reverse_dns):
    if not ip.is_global:
        return {
            "owner_name": reverse_dns if reverse_dns != "Not available" else "Not available for private or special-use IPs",
            "ownership_lookup": "Skipped for non-public IP addresses",
        }

    if IPWhois is None:
        return {
            "owner_name": reverse_dns if reverse_dns != "Not available" else "Unavailable",
            "ownership_lookup": reverse_dns_fallback_message("ipwhois package is not installed", reverse_dns),
        }

    try:
        rdap_result = IPWhois(value).lookup_rdap(depth=1)
    except Exception:
        return {
            "owner_name": reverse_dns if reverse_dns != "Not available" else "Unavailable",
            "ownership_lookup": reverse_dns_fallback_message("RDAP lookup failed", reverse_dns),
        }

    network = rdap_result.get("network", {})
    asn_description = rdap_result.get("asn_description") or "Not available"
    owner_name = derive_owner_name(asn_description, network.get("name"))

    return {
        "owner_name": owner_name,
        "asn": rdap_result.get("asn", "Not available"),
        "asn_description": asn_description,
        "asn_registry": rdap_result.get("asn_registry", "Not available"),
        "asn_country_code": rdap_result.get("asn_country_code", "Not available"),
        "network_name": network.get("name", "Not available"),
        "network_cidr": network.get("cidr", "Not available"),
        "network_country": network.get("country", "Not available"),
        "network_start_address": network.get("start_address", "Not available"),
        "network_end_address": network.get("end_address", "Not available"),
        "ownership_lookup": "RDAP lookup succeeded",
    }


def derive_owner_name(asn_description, network_name):
    if asn_description and asn_description != "Not available":
        return asn_description.split(",")[0].strip()

    if network_name:
        return network_name

    return "Not available"


def lookup_reverse_dns(value):
    try:
        hostname, _, _ = socket.gethostbyaddr(value)
        return hostname
    except Exception:
        return "Not available"


def reverse_dns_fallback_message(message, reverse_dns):
    if reverse_dns != "Not available":
        return f"{message}; reverse DNS fallback used"

    return message

def enrich_domain(value):
    labels = value.split(".")

    return {
        "artifact_type": "Domain",
        "value": value,
        "tld": labels[-1],
        "label_count": len(labels), #how many parts of the domain were split by the dots
    }


def enrich_url(value):

    parsed = urlparse(value)

    return {
        "artifact_type": "URL",
        "value": value,
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "path": parsed.path,
    }

def enrich_hash(value):
    hash_length = len(value)

    if hash_length == 32:
        hash_type = "MD5"
    elif hash_length == 40:
        hash_type = "SHA1"
    elif hash_length == 64:
        hash_type = "SHA256"
    else:
        hash_type = "Unknown"

    return {
        "artifact_type": "File Hash",
        "value": value,
        "hash_type": hash_type,
        "length": hash_length,
    }
