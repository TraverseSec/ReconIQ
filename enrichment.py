from urllib.parse import urlparse
import ipaddress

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

    return {
        "artifact_type": "IP Address",
        "value": value,
        "version": ip.version,
        "is_private": ip.is_private,
        "is_global": ip.is_global,
    }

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