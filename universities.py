"""University registry for Silk Route sign-up.

Only IUST is available for now. To add a university later:
  1. add an entry below (code, name, email domains, active=True), and
  2. update the database constraint chk_iust_email in a reviewed
     migration, because the database also restricts email domains.

The email domains for IUST are the ones already enforced by the
existing chk_iust_email constraint; none are invented here.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class University:
    code: str
    name: str
    short_name: str
    email_domains: tuple
    active: bool = True

    @property
    def primary_domain(self) -> str:
        return self.email_domains[0]


UNIVERSITIES = {
    "iust": University(
        code="iust",
        name="Islamic University of Science and Technology",
        short_name="IUST",
        email_domains=("iust.ac.in", "islamicuniversity.edu.in"),
    ),
}

DEFAULT_UNIVERSITY_CODE = "iust"


def active_universities():
    return [u for u in UNIVERSITIES.values() if u.active]


def get_university(code):
    """Return the active university for a code, or None."""
    uni = UNIVERSITIES.get((code or "").strip().lower())
    return uni if uni and uni.active else None


def university_for_email(email):
    """Return the university whose email domain matches this address, or None.

    Accounts do not store a university; it follows from the verified
    university email address. Inactive universities still match here so
    existing accounts keep showing their university."""
    domain = (email or "").strip().lower().rpartition("@")[2]
    if not domain:
        return None
    for uni in UNIVERSITIES.values():
        if domain in uni.email_domains:
            return uni
    return None
