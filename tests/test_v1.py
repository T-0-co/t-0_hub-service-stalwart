"""Mail tools against Stalwart 1.x behaviour, with 0.16 next to it where the two differ.

The 1.x behaviour of the fake was compared with a real 1.3.2 (empty store) on 2026-12-23.
"""

from __future__ import annotations

import pytest

from stalwart_mcp import ops, sieve_guard
from stalwart_mcp.credentials import credential_from_headers
from stalwart_mcp.errors import InvalidInput, NotFound, Refused
from stalwart_mcp.jmap import Jmap
from tests.conftest import USER

TEAM = "hallo@team.example"
GROUP = "support@team.example"
INCLUDING = 'require ["include"];\ninclude :personal "managed";\nkeep;'


@pytest.fixture
def v1(fake):
    fake.v1 = True
    return fake


@pytest.fixture
def team(fake):
    acc = fake.add_account(TEAM, password="team-pass", name=TEAM)
    fake.add_identity(acc, TEAM, "Team")
    return acc


@pytest.fixture
def owner(runtime, team) -> Jmap:
    return Jmap(runtime, credential_from_headers({"authorization": f"Bearer {TEAM}:team-pass"}))


@pytest.fixture
def group(fake):
    acc = fake.add_account(GROUP, password="unused", name=GROUP)
    fake.add_identity(acc, GROUP, "Support")
    fake.add_member(acc, fake.acc_id)
    return acc


# ---------------------------------------------------------------------- session


@pytest.mark.parametrize("is_v1", [False, True])
async def test_generation_comes_from_the_session(fake, j, is_v1):
    fake.v1 = is_v1
    assert (await j.session()).is_v1 is is_v1
    assert (await ops.account_info(j))["server"]["stalwart"] == ("1.x" if is_v1 else "0.16")


async def test_unknown_state_means_resync(v1, j):
    """1.x answers a bad state with the method error invalidArguments, not with HTTP 400."""
    res = await ops.list_changes(j, since_state="bogus")
    assert res["resync_required"] is True and res["state"]


# ---------------------------------------------------------------------- shared and group mailboxes


async def test_group_mailbox_can_send_on_v1(v1, group, j):
    info = await ops.account_info(j)
    entry = next(a for a in info["accounts"] if a["name"] == GROUP)
    assert entry["group"] is True and "shared" not in entry and "can_send" not in entry
    draft = await ops.write_email(j, to=["x@y.example"], subject="Hi", body="Hello", account=GROUP)
    sent = await ops.send_email(j, draft["draft_id"], ["x@y.example"], account=GROUP)
    assert sent["from"] == GROUP and len(v1.outbox) == 1
    assert (await ops.set_vacation(j, enabled=True, text="Away", account=GROUP))["enabled"] is True


async def test_group_mailbox_counts_as_shared_on_v0(fake, group, j):
    """0.16 gives clients no way to tell a group from a share, so sending stays refused there."""
    entry = next(a for a in (await ops.account_info(j))["accounts"] if a["name"] == GROUP)
    assert entry["shared"] is True and entry["can_send"] is False


async def test_shared_mailbox_still_cannot_send_on_v1(v1, team, owner, j):
    await ops.share_mailbox(owner, "grant", with_user=USER, confirm=True)
    entry = next(a for a in (await ops.account_info(j))["accounts"] if a["name"] == TEAM)
    assert entry["shared"] is True and entry["can_send"] is False
    draft = await ops.write_email(j, to=["x@y.example"], subject="Hi", body="Hello", account=TEAM)
    with pytest.raises(Refused):
        await ops.send_email(j, draft["draft_id"], ["x@y.example"], account=TEAM)
    with pytest.raises(Refused):
        await ops.list_filters(j, account=TEAM)


@pytest.mark.parametrize("is_v1", [False, True])
async def test_attachment_in_a_shared_draft(fake, team, owner, j, is_v1):
    """Uploads into a shared account are refused; the blob goes through the login's own account."""
    fake.v1 = is_v1
    await ops.share_mailbox(owner, "grant", with_user=USER, confirm=True)
    files = [{"name": "a.txt", "text": "attached"}]
    draft = await ops.write_email(j, to=["x@y.example"], subject="Hi", body="Hello", account=TEAM, attachments=files)
    assert draft["attachments"] == ["a.txt"]
    read = await ops.read_email(j, draft["draft_id"], account=TEAM)
    assert read["emails"][0]["attachments"][0]["name"] == "a.txt"


async def test_sharing_explains_disabled_directory_queries(v1, team, owner):
    v1.directory_queries = False
    with pytest.raises(Refused) as exc:
        await ops.share_mailbox(owner, "grant", with_user=USER, confirm=True)
    assert "allowDirectoryQueries" in exc.value.hint
    assert (await ops.share_mailbox(owner, "list"))["shared_with"] is None  # needs no lookup


async def test_existing_share_without_directory_queries(v1, team, owner, j):
    """The person behind a share has no name then; list says so and revoke takes the id."""
    await ops.share_mailbox(owner, "grant", with_user=USER, confirm=True)
    assert "names_unresolved" not in await ops.share_mailbox(owner, "list")
    v1.directory_queries = False
    listed = await ops.share_mailbox(owner, "list")
    assert list(listed["shared_with"]) == [v1.acc_id]
    assert v1.acc_id in listed["names_unresolved"] and "allowDirectoryQueries" in listed["names_unresolved"]

    with pytest.raises(Refused) as exc:
        await ops.share_mailbox(owner, "revoke", with_user=USER)
    assert "id that action=list shows" in exc.value.hint
    for nobody in (None, "", "nobody"):
        with pytest.raises(InvalidInput):
            await ops.share_mailbox(owner, "revoke", with_user=nobody)
    with pytest.raises(InvalidInput):  # an id is no way to grant
        await ops.share_mailbox(owner, "grant", with_user=v1.acc_id, confirm=True)

    one = await ops.share_mailbox(owner, "revoke", with_user=v1.acc_id, mailbox="inbox")
    assert one["revoked"] == 1 and v1.acc_id in one["names_unresolved"]
    rest = await ops.share_mailbox(owner, "revoke", with_user=v1.acc_id)
    assert rest["revoked"] == len(v1.account(team).mailboxes) - 1 and "names_unresolved" not in rest
    assert not any(mb["shareWith"] for mb in v1.account(team).mailboxes.values())


async def test_revoke_by_address_of_a_mutual_share_without_directory_queries(v1, team, owner, j):
    """The server names people whose mailbox the login can open itself, so list shows no id for them."""
    await ops.share_mailbox(owner, "grant", with_user=USER, confirm=True)
    await ops.share_mailbox(j, "grant", with_user=TEAM, confirm=True)
    v1.directory_queries = False
    assert list((await ops.share_mailbox(owner, "list"))["shared_with"]) == [USER]
    assert (await ops.share_mailbox(owner, "revoke", with_user=USER.upper()))["revoked"] == len(v1.account(team).mailboxes)


async def test_revoke_still_looks_up_addresses(v1, owner):
    with pytest.raises(NotFound):
        await ops.share_mailbox(owner, "revoke", with_user="nobody@example.com")


# ---------------------------------------------------------------------- Sieve and vacation


@pytest.mark.parametrize(("is_v1", "name"), [(True, "managed"), (True, "Managed"), (False, "vacation")])
async def test_server_script_is_protected(fake, j, is_v1, name):
    fake.v1 = is_v1
    await ops.set_vacation(j, enabled=True, text="Away")
    for call in (ops.save_filter(j, name, "keep;"), ops.delete_filter(j, name)):
        with pytest.raises(Refused) as exc:
            await call
        assert "set_vacation" in exc.value.hint
    script = (await ops.list_filters(j))["filters"][0]
    assert script["active"] and "set_vacation" in script["managed_by_server"]


async def test_the_name_is_free_on_the_other_generation(v1, j):
    assert (await ops.save_filter(j, "vacation", "keep;"))["saved"] is True


@pytest.mark.parametrize("is_v1", [False, True])
async def test_vacation_reports_the_filter_it_switched_off(fake, j, is_v1):
    fake.v1 = is_v1
    await ops.save_filter(j, "mine", "keep;")
    res = await ops.set_vacation(j, enabled=True, text="Away")
    assert res["deactivated_filters"] == ["mine"] and "mine" in res["warning"]
    again = await ops.set_vacation(j, enabled=True, text="Still away")
    assert "deactivated_filters" not in again and "warning" not in again


async def test_filter_that_includes_managed_keeps_the_vacation_response(v1, j):
    with pytest.raises(InvalidInput) as missing:
        await ops.save_filter(j, "mine", INCLUDING)  # nothing to include yet
    assert ':optional "managed"' in missing.value.hint
    await ops.set_vacation(j, enabled=True, text="Away")
    with pytest.raises(Refused) as exc:
        await ops.save_filter(j, "mine", "keep;")
    assert 'include :personal "managed"' in exc.value.hint
    saved = await ops.save_filter(j, "mine", INCLUDING)
    assert saved["active"] and saved["includes_server_script"] and "deactivated" not in saved
    assert "deactivated_filters" not in await ops.set_vacation(j, enabled=True, text="Longer")


async def test_optional_include_can_be_saved_before_the_first_vacation_response(v1, j):
    saved = await ops.save_filter(j, "mine", INCLUDING.replace(":personal", ":personal :optional"))
    assert saved["active"] and saved["includes_server_script"]
    assert "deactivated_filters" not in await ops.set_vacation(j, enabled=True, text="Away")


def test_requires_script():
    assert sieve_guard.requires_script(INCLUDING, "managed")
    assert not sieve_guard.requires_script('include :personal :OPTIONAL "managed";', "managed")
    assert sieve_guard.requires_script('include :optional "managed"; include "managed";', "managed")
    assert not sieve_guard.requires_script('include "other";', "managed")


def test_includes_script():
    assert sieve_guard.includes_script(INCLUDING, "managed")
    assert sieve_guard.includes_script('include :once :optional "Managed";', "managed")
    assert not sieve_guard.includes_script('include :global "managed";', "managed")
    assert not sieve_guard.includes_script('# include "managed";\nkeep;', "managed")
    assert not sieve_guard.includes_script('include "managed2";', "managed")
