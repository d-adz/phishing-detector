# Phishing Email Detector

Scores a `.eml` file for phishing signs and explains every flag. Python 3.9+, no dependencies.

    python detector.py sample_phish.eml
    python -m unittest

## Checks
- Sender: brand impersonation, Reply-To mismatch, SPF/DKIM/DMARC failures
- Links: disguised text, raw IPs, punycode, shorteners, lookalike domains
- Content: urgency, credential requests, generic greetings, risky attachments

## Limitations
- Rule-based with hand-picked weights, not measured against a labelled dataset
- Small brand list; English phrases only
- Trusts the Authentication-Results headers in the file, which can be forged
- A low score does not mean an email is safe
