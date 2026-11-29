"""mailchecker: evaluate the email configuration and security of domains."""

__version__ = "0.2.13"
NAME = "mailchecker"
BANNER = f"{NAME} {__version__}"
TAGLINE = "Checks a domain's mail DNS, authentication, transport security and reputation."
METHOD = "DNS, SMTP and HTTPS checks; the open-relay probe runs only when asked."
USER_AGENT = f"mailchecker/{__version__} (email security assessment)"
