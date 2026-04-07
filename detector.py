import ipaddress
from urllib.parse import urlparse


def normalize_input(raw_value):
    if raw_value is None:
        return ""
    return str(raw_value).strip()

def is_valid_ip(clean_input):
    clean_input = normalize_input(clean_input)

    if not clean_input:
        return False
    
    try:
        ipaddress.ip_address(clean_input)
        return True
    except ValueError:
        return False
        
def is_valid_url(clean_input):

    clean_input = normalize_input(clean_input)

    if not clean_input or " " in clean_input:
        return False

    parsed = urlparse(clean_input)

    if parsed.scheme.lower() not in ("http", "https"):
        return False

    if not parsed.hostname:
        return False

    host = parsed.hostname.lower()

    return is_valid_ip(host) or is_valid_domain(host)


def is_valid_hash(clean_input):

    clean_input = normalize_input(clean_input).lower()

    if not clean_input:
        return False
    
    allowed_lengths = (32, 40, 64)

    hex_chars = "0123456789abcdef"

    if len(clean_input) not in allowed_lengths:
        return False
    
    return all(char in hex_chars for char in clean_input)

def is_valid_domain(clean_input):

    clean_input = normalize_input(clean_input).lower()

    if not clean_input:
        return False
    
    if "://" in clean_input:
        return False
    
    if any(char in clean_input for char in(" ", "/", ":", "?", "#")):
        return False
    
    if "." not in clean_input:
        return False
        
    labels = clean_input.split(".")

    if any(label == "" for label in labels):
        return False
    
    for label in labels:
        if label.startswith("-") or label.endswith("-"):
            return False
        
        if not all(char.isalnum() or char == "-" for char in label): #makes sure string is only letters
            return False
        
    tld = labels[-1] #gets the top level domain

    if len(tld) < 2 or not tld.isalpha(): #checks if tld is more than 2 letters and that it only contains alphanumeric characters
        return False
    
    return True
    
def detect_artifact_type(clean_input):

    clean_input = normalize_input(clean_input)

    if not clean_input:
        return "Invalid input"

    if is_valid_url(clean_input):
        return "URL"

    if is_valid_ip(clean_input):
        return "IP Address"

    if is_valid_hash(clean_input):
        return "File Hash"

    if is_valid_domain(clean_input):
        return "Domain"

    return "Invalid input"