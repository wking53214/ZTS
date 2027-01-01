# Grant issuer and status service (example)

ZTS releases nothing without two services it does not contain. This folder is a small working version of both, for you to
run. It is an example, not part of the `zts` package, and it has not run in any production.

| Service | What it does | Who calls it |
|---|---|---|
| Issuer (`issuer.py grants`) | Signs a grant: permission for one exact text, one identity, one scope, one release id, for a short time | Your application |
| Status (`issuer.py status`) | Says whether a grant is still good or has been cancelled | ZTS, on every release |

## Set-up, once

Run these on an account of their own, preferably a machine that is neither the application's nor the release service's.
Both services and the operator commands use one account, because they share one state file.

1. Install: `pip install "zts[cns,enforcer,trust] @ git+https://github.com/wking53214/ZTS.git@<the commit you reviewed>"`, and copy this folder.
2. Make the two signing keys. Each command prints an entry for the trust root:
   `python issuer.py keygen grant /etc/issuer/grant.key` and `python issuer.py keygen status /etc/issuer/status.key`
3. Add both entries to the trust root through your review process (`examples/trust_root_repo/`). Copy the reviewed trust
   root to this machine as well: the issuer checks its own keys and the identity keys against it.
4. Make a token for each application: `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Give the application
   the token and put only its SHA-256 in the config: `printf %s 'THE-TOKEN' | sha256sum`
5. Copy `issuer.example.json` to `/etc/issuer/issuer.json` and fill it in. `policy_version`, `audience` and `profile` must
   equal the release service's (`assemble_example.py`), or every release is refused.
6. Get a TLS certificate for this machine's name, then start both: `python issuer.py grants /etc/issuer/issuer.json` and
   `python issuer.py status /etc/issuer/issuer.json`
7. Point ZTS at the status service: `STATUS_URL` (and `STATUS_CA_FILE` for a private certificate authority) in
   `assemble_example.py`.

The application gets a grant with `request_grant.py` and passes it to the release service.

## Cancelling

| To cancel | Command |
|---|---|
| One release | `python issuer.py revoke issuer.json --release-id rel-42` |
| Everything for one person | `python issuer.py revoke issuer.json --subject tenant-1 alice` |
| Everything in one scope | `python issuer.py revoke issuer.json --scope tenant-1/ops-report` |
| Everything | `python issuer.py revoke issuer.json --all` |

The last three also stop new grants until you `lift` them. A grant cancelled once stays cancelled, lifted or not.
Cancelling takes effect on the next release, because ZTS asks every time. It cannot recall text already delivered.
`python issuer.py list issuer.json` shows recent grants.

## Limits, plainly

* **No person approves a release.** A grant is issued by rule: a known application, inside its list, with a signed identity.
  If you need a person to approve, that is a different and larger piece of work.
* **The keys are files.** Anyone who can read the grant key can issue any grant. Keep the account closed and rotate the keys
  (the printed entries expire after 90 days; `--days` changes that).
* **The lists are independent.** A requester allowed two tenants and two subjects may ask for any pairing of them, in any of
  its scopes. Give applications that must not mix their own entry.
* **The issuer never sees the text**, only its SHA-256. Content rules are ZTS's job.
* One grant per release id. To try again after a refusal at delivery, use a new release id.
* The servers are plain threaded HTTPS. Put them on a private network; they are not built to face the public internet.
* If either service is down, ZTS releases nothing. That is intended.
