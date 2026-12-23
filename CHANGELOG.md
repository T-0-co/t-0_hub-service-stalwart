# Changelog

Version stamps that must always match: `src/stalwart_mcp/__init__.py` (`__version__`), `pyproject.toml`,
both generated manifests and the first entry below. `tests/test_versions.py` checks it.

## [0.3.0] (2026-12-23)

Works with Stalwart 1.x and still with 0.16. Which one it talks to is read from the JMAP session, without an extra request or setting. Checked against a real 1.3.2 with an empty store; the names used were compared by script with the schemas of 0.16.27 and 1.3.2.

### Added

* **Stalwart 1.x support.** The renamed fields are bridged in `compat.py`: `Domain.enable`, `EmailAlias.enable`, `PasswordCredential.otpUrl`, `DmarcReport.dateRangeStart`, `SpamClassify.mailFrom` and `rcptTo`. Without this, `diagnose kind=spam` failed on 1.x, and disabled domains and aliases, two-factor logins and the start of DMARC reports were silently wrong or missing.
* `scripts/check_schema.py` compares every name the admin tools use with the schema of a Stalwart release. Run it before a server upgrade.
* **Sending from group mailboxes** on 1.x: a mailbox of a group the login is a member of is marked `group` in `account_info`, and sending, identities, filters and vacation work there. Mailboxes that are only shared still cannot send, on 1.x either.
* `save_filter` accepts `include :personal :optional "managed"` before the account has a `managed` script, so a filter can be prepared before the first vacation response. Not yet tested with a delivery.
* `admin_info` and `account_info` name the server generation. `ReloadSettings` returns the configuration warnings of 1.x. `list_tasks failed_only` includes the 1.x status `Stalled`.

### Changed

* The server's own Sieve script (`managed` in 1.x, `vacation` in 0.16) is marked in `list_filters` and refused by `save_filter` and `delete_filter`. Deleting it on 1.x erased the vacation response, the webmail rules and the sender lists.
* `save_filter` accepts a script that includes `managed` next to the vacation response, and explains this when the server's script is active.
* `set_vacation` says so when it switched the user's own filter off.
* `share_mailbox` explains when the server does not let users look up addresses. That is the default in 1.x; an administrator has to set `Sharing.allowDirectoryQueries`. Existing shares can be revoked without it: `list` says for which users the server gives no name, and `revoke` accepts the id shown there.
* `list_tasks` reports when `limit` cut the list, with the count per status. With `failed_only`, stalled tasks (sorted by due date) come before failed ones, which have none.

### Fixed

* Attachments in drafts for a shared mailbox: the upload went into the shared account, which Stalwart refuses. It now goes through the login's own account.
* `query_objects` reads every settings object, also one that was never saved. It returned an empty list or `unknownMethod`.
* An exceeded quota (HTTP 403) no longer locks the credential for an hour; it is reported as `QUOTA_EXCEEDED`. The same goes for a refused upload into a shared account. Every 401 and every other 403 still counts as a rejected login.
* `list_changes` asks for a resync on 1.x when the state is not valid, instead of failing.

## [0.2.2] (2026-12-10)

### Security

* The image takes the current Debian fixes at build time and carries no pip. Ten high findings of the image scan were the reason.
* CI builds without a layer cache, so every build runs the upgrade step again.

## [0.2.1] (2026-12-06)

The connect wizard leads a user to the right screen. Found in the first walk with a real user on hub.t-0.co.

### Changed

* **Step 1 of the wizard links to the Stalwart web interface.** The hub fills `${STALWART_URL}` from the service's stored values. A URL fixed in the manifest is written into the link directly.
* Step 1 warns that a failed sign-in must not be repeated, because Stalwart blocks the network address.
* The wizard texts of both manifests use the labels of the Stalwart web interface: `Credentials › App Passwords` and `Same permissions as account`, not `Account › …` and `Inherit`.

## [0.2.0] (2026-10-02)

Shared mailboxes: one login works in several mailboxes, via Stalwart's mailbox ACLs.

### Added

* **`share_mailbox`** (21st mail tool): list, grant (`read` / `edit`) or revoke other users' access to the login's own folders (JMAP Sharing, RFC 9670). Granting requires `confirm=true`.
* **`account="*"`** for `search_emails` (merged newest first, rows carry their account, paging up to 200 rows per account) and `list_changes` (one state token `*:<account>=<state>,…`; accounts shared later start fresh).
* `account_info` lists shared accounts with `can_send: false` and explains what works in a shared mailbox.

### Changed

* `write_email` in a shared mailbox saves the draft there. The sender defaults to the address the original was sent to if it belongs to the mailbox's domain, otherwise the mailbox address.
* `send_email`, filters and the vacation response refuse shared mailboxes with an explanation. Stalwart 0.16 treats identities, submission, Sieve, vacation and quota as owner-only and answered `forbidden`.
* Unknown account names refetch the cached session once, so a mailbox shared a moment ago is found.

## [0.1.0] (2026-10-02)

First version: an MCP server for Stalwart 0.16 over JMAP, as hub sidecar or standalone.

### Added

* **20 mail tools** (`/mcp`): account info, mailboxes, search with detail levels (`subjects` / `summary` / `headers`),
  read, threads, attachments (PDF/text → text, images → image, attached `.eml` parsed, raw source), change polling
  (`list_changes`), Sieve filters (list/save/delete with validation, backup and a guard against external redirects),
  drafts (new/reply/reply-all/forward) and sending with `confirm_recipients`, move, flags, spam reports, deletion,
  mailbox management, vacation response, List-Unsubscribe one-click with SSRF protection.
* **24 admin tools** (`/admin/mcp`) over the JMAP management API (`urn:stalwart:jmap`): accounts and groups (aliases,
  quota, admin role, disable, password reset), domains with DNS zone text, mailing lists, outbound queue, blocked and
  allowed IPs (with the reload the running server needs), DMARC/TLS report summaries, log search, background tasks,
  reload actions, DMARC/spam diagnosis, and generic read/write access to all management objects.
* Transport rules learned on a production Stalwart: rejected credentials are quarantined and never retried, one
  process-wide pacing budget, `Email/changes` isolated, ban-like 429s pause all traffic.
* Hub manifests generated from the tool lists (`scripts/gen_service_yaml.py`), multi-arch image, CI.
