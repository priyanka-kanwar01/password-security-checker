# Password Security Analyzer

A privacy-first cybersecurity toolkit that checks password strength, creates SHA-256 hashes, encrypts with Fernet, and checks passwords against known breaches using the Have I Been Pwned (HIBP) Pwned Passwords API with k-anonymity.

**The app has no database, no accounts, no cookies, and no analytics. It is designed not to retain passwords or personal information.**

## Project Overview

Most password checkers ask you to hand over the one thing you are trying to protect. This project takes the opposite approach: wherever practical, the password never leaves the browser. Strength analysis, SHA-256 hashing, and the SHA-1 step of the breach check all run in client-side JavaScript. The Flask backend only does the two jobs a browser should not do itself: Fernet encryption (the key must stay secret) and relaying a 5-character hash prefix to HIBP.

## Features

1. **Password strength checker.** Live feedback while typing: length, uppercase, lowercase, numbers, special characters, repeated characters, sequences (`abc`, `123`), keyboard patterns (`qwer`), and common-password detection. Shows a segmented meter, a score out of 6, a label (Weak, Medium, Strong, Very Strong), and recommendations.
2. **SHA-256 hash generator.** Uses the browser's Web Crypto API, displays the 64-character hexadecimal hash, and includes a Copy button. The UI states clearly that hashing is one-way and is not encryption.
3. **Fernet encryption.** Encrypts on the server with a key read from an environment variable. Includes Encrypt, Copy ciphertext, and Clear buttons. The key is never sent to the browser.
4. **Data breach checker.** HIBP range API with k-anonymity. Only the first 5 characters of the SHA-1 hash leave the browser. The suffix comparison happens locally.

## Tech Stack

```text
Python
Flask
HTML5
CSS3
JavaScript
SHA-256
Fernet
HIBP API
k-Anonymity
```

Dependencies are kept minimal: `Flask`, `cryptography`, `requests`, `python-dotenv`. The frontend uses no libraries, no CDNs, and no web fonts.

## Project Structure

```text
password-security-analyzer/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── .env.example
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/app.js
└── tests/
    └── test_app.py
```

## Installation

```bash
python -m venv venv
```

Activate it.

Windows:

```bash
venv\Scripts\activate
```

Linux/macOS:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Optional: configure a persistent encryption key.

```bash
cp .env.example .env
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# paste the output into .env as FERNET_KEY=...
```

Run:

```bash
python app.py
```

Then open:

```text
http://127.0.0.1:5000
```

Browsers only enable the Web Crypto API on `localhost`, `127.0.0.1`, or HTTPS pages. Opening the app over plain HTTP on another address will disable hashing and breach checks.

### Run the tests

```bash
python -m unittest discover -s tests -v
```

The strength and hashing tests execute the real `static/js/app.js` with Node.js and compare results against Python's `hashlib`. If Node.js is not installed, those tests are skipped and the rest still run.

## Security Architecture

```text
User
 └── Browser
      ├── Strength analysis ........ JavaScript (nothing sent)
      ├── SHA-256 hash ............. Web Crypto API (nothing sent)
      ├── Breach check ............. SHA-1 locally, send 5-character prefix only
      └── Encryption ............... POST to Flask (password sent to the server)
```

| Feature | Runs in | Leaves the browser |
| --- | --- | --- |
| Strength | Browser | Nothing |
| SHA-256 | Browser | Nothing |
| Breach check | Browser hashes; server relays | First 5 characters of the SHA-1 hash |
| Fernet encryption | Server | The password (discarded after encryption) |

### Why hashing is not encryption

- **SHA-256 is a one-way hash.** It maps any input to a fixed 256-bit value. There is no key and no way to recover the input from the hash, other than guessing candidates and hashing them.
- **Fernet is reversible encryption.** It uses AES-128-CBC with HMAC-SHA256 authentication. Anyone with the key can decrypt the token; anyone without it cannot.
- **Plain SHA-256 is not a safe way to store passwords.** Fast hashes are easy to brute-force. Real systems use a slow, salted password hash such as Argon2id, bcrypt, or scrypt. SHA-256 is shown here as an educational demonstration.
- **SHA-1 is used only because HIBP indexes passwords by SHA-1.** It is not used for any security decision here.

### How HIBP k-anonymity protects the password

1. The browser computes the SHA-1 hash of the password locally, for example `21BD1 0018...`.
2. It sends only the first 5 hex characters (`21BD1`) to the Flask backend, which forwards them to `https://api.pwnedpasswords.com/range/21BD1`.
3. HIBP returns every hash suffix in its dataset that starts with that prefix, typically hundreds of entries. The backend sends `Add-Padding: true` so response size does not reveal the true number of matches.
4. The backend returns the suffixes to the browser, and the browser looks for its own suffix in the list.

HIBP only ever sees a prefix shared by many different passwords, so it cannot tell which one you were checking. The full hash and the password never leave your device. The backend relays the prefix instead of the browser calling HIBP directly so the page can use a strict Content Security Policy (`connect-src 'self'`).

### Secure coding measures

- No database, sessions, cookies, or files written at runtime.
- Passwords are never logged, printed, or placed in URLs, error messages, or `localStorage` / `sessionStorage`. Tests verify this with a sentinel value.
- API errors are generic JSON and never echo request data.
- Input validation: JSON object required, string type, length limits, 5-hex-character prefix check, 8 KB request size cap.
- All DOM output uses `textContent`. There is no `innerHTML` and no `eval`.
- Security headers: `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, `Cache-Control: no-store`, and HSTS when served over HTTPS.
- Upstream requests have connect and read timeouts, and redirects are not followed.
- The Fernet key comes from `FERNET_KEY`. With `APP_ENV=production` the app refuses to start without it. In development it uses a temporary in-memory key that is never printed or saved.
- `debug=False` is hard-coded because the Werkzeug debugger can display local variables.

## Privacy Policy

This application is designed not to retain passwords or personal information. It has no database and no user accounts. It does not set cookies, use analytics, or load third-party scripts, fonts, or trackers. The password you type exists only in the page's input field and in short-lived variables, and the field is cleared when you leave the page. When you use Encrypt, the password is sent to the server for that single request, encrypted in memory, and discarded; it is not logged or saved. When you use the breach check, only a 5-character SHA-1 prefix is sent.

Standard web server access logs record request paths and status codes, not request bodies. If you deploy this behind a reverse proxy, make sure the proxy is not configured to log request bodies.

## Limitations

- A "no match found" result does **not** guarantee a password is safe or has never been exposed. It only means no match was found in the HIBP dataset at the time of checking.
- HIBP only represents the datasets available through its service.
- The strength score is a heuristic estimate. It does not use a full dictionary and can overrate a long passphrase made of common words. Treat it as guidance.
- The encryption feature sends the password to the server, unlike the other three features. Run it only over HTTPS in any real deployment.
- Ciphertext produced with the development key cannot be decrypted after a restart. The app intentionally has no decrypt endpoint.
- There is no rate limiting. Add it (for example with Flask-Limiter) before exposing the app publicly.
- This is an educational cybersecurity project. Production deployment requires additional hardening: HTTPS, a production WSGI server (such as gunicorn), rate limiting, a secret manager for the key, key rotation (for example `MultiFernet`), and monitoring.

## GitHub Security Checklist

- `.env`, `secret.key`, `*.key`, `venv/`, and `__pycache__/` are in `.gitignore`.
- `.env.example` contains no real secrets.
- Tests use dummy values only.
- Before pushing, run `git status` and confirm no `.env` file is staged.

## Acknowledgements

Breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/Passwords) (Troy Hunt) through its Pwned Passwords API.
