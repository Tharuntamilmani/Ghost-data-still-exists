"""Current and historical identity resolution for deletion subjects."""

import csv
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


def sha256_email(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


@dataclass
class SubjectIdentity:
    user_id: str
    emails: Set[str] = field(default_factory=set)
    phones: Set[str] = field(default_factory=set)
    names: Set[str] = field(default_factory=set)
    email_hashes: Set[str] = field(default_factory=set)
    audit_ids: List[str] = field(default_factory=list)


class IdentityResolver:
    """Resolves a request email (current or historical) to all known identifiers."""

    def __init__(self, identities_csv: Path, audit_log_csv: Path):
        self.users: Dict[str, SubjectIdentity] = {}
        self.email_to_user: Dict[str, str] = {}
        self.hash_to_user: Dict[str, str] = {}
        self._audit_rows: List[dict] = []

        self._load_identities(identities_csv)
        self._load_audit_log(audit_log_csv)

    def _load_identities(self, path: Path) -> None:
        with open(path, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                uid = row["user_id"].strip()
                ident = SubjectIdentity(user_id=uid)
                email = row["email"].strip().lower()
                if email:
                    ident.emails.add(email)
                    ident.email_hashes.add(sha256_email(email))
                    self.email_to_user[email] = uid
                eh = row["email_hash"].strip().lower()
                if eh:
                    ident.email_hashes.add(eh)
                    self.hash_to_user[eh] = uid
                phone = row["phone"].strip()
                if phone:
                    ident.phones.add(phone)
                name = row["name"].strip()
                if name:
                    ident.names.add(name)
                self.users[uid] = ident

    def _load_audit_log(self, path: Path) -> None:
        with open(path, encoding="utf-8", newline="") as f:
            self._audit_rows = list(csv.DictReader(f))

        for row in self._audit_rows:
            uid = row["user_id"].strip()
            ident = self.users.setdefault(uid, SubjectIdentity(user_id=uid))
            ident.audit_ids.append(row["audit_id"].strip())
            field_name = row["field_name"].strip()
            for val_col in ("old_value", "new_value"):
                val = (row.get(val_col) or "").strip()
                if not val:
                    continue
                if field_name == "email":
                    el = val.lower()
                    ident.emails.add(el)
                    eh = sha256_email(el)
                    ident.email_hashes.add(eh)
                    self.email_to_user.setdefault(el, uid)
                    self.hash_to_user.setdefault(eh, uid)
                elif field_name == "email_hash":
                    ehl = val.lower()
                    ident.email_hashes.add(ehl)
                    self.hash_to_user.setdefault(ehl, uid)
                elif field_name == "phone":
                    ident.phones.add(val)
                elif field_name == "name":
                    ident.names.add(val)

    def resolve(self, email: str, audit_at: Optional[str] = None) -> Optional[SubjectIdentity]:
        """Resolve an email address to its SubjectIdentity (including historical aliases)."""
        el = email.strip().lower()
        uid = self.email_to_user.get(el)
        if not uid:
            uid = self.hash_to_user.get(sha256_email(el))
        if not uid:
            return None
        # Return full identity; audit_at filtering on evidence is handled by state engine
        return self.users.get(uid)
