import re
import itertools
from urllib.parse import urlparse

SHORTENING_SERVICES = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
    'buff.ly', 'is.gd', 'rebrand.ly', 'cutt.ly', 'tiny.cc'
]

PHISH_HINTS = [
    'login', 'verify', 'secure', 'account', 'update', 'banking',
    'confirm', 'password', 'signin', 'paypal'
]

SUSPICIOUS_TLDS = [
    '.zip', '.review', '.country', '.kim', '.cricket', '.science',
    '.work', '.party', '.gq', '.link', '.tk', '.ml', '.ga', '.cf'
]

def _get_words(text):
    return re.split(r'[\-\_\.\/@\?=&\s]+', text)

def extract_features(url):
    try:
        if not url.startswith('http'):
            url = 'https://' + url

        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        path = parsed.path or ''

        words_raw = _get_words(url)
        words_raw_lens = [len(w) for w in words_raw if w]

        features = {
            'length_url': len(url),
            'length_hostname': len(hostname),
            'ip': 1 if re.match(r'^\d+\.\d+\.\d+\.\d+$', hostname) else 0,
            'nb_dots': url.count('.'),
            'nb_hyphens': url.count('-'),
            'nb_at': url.count('@'),
            'nb_qm': url.count('?'),
            'nb_and': url.count('&'),
            'nb_eq': url.count('='),
            'nb_www': 1 if 'www' in hostname else 0,
            'https_token': 1 if url.startswith('https') else 0,
            'ratio_digits_url': sum(c.isdigit() for c in url) / len(url),
            'nb_subdomains': max(len(hostname.split('.')) - 2, 0) if hostname else 0,
            'prefix_suffix': 1 if '-' in hostname else 0,
            'shortening_service': 1 if any(s in url for s in SHORTENING_SERVICES) else 0,
            'phish_hints': sum(word in url.lower() for word in PHISH_HINTS),
            'suspecious_tld': 1 if any(url.endswith(t) for t in SUSPICIOUS_TLDS) else 0,
            'avg_word_len': sum(words_raw_lens)/len(words_raw_lens) if words_raw_lens else 0,
        }

        return features

    except Exception:
        return None