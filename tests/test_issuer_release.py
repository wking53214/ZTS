"""The shipped release service with examples/issuer_service in place of the stand-ins: the grant comes over HTTPS from the
issuer, and ZTS asks this status service before delivering."""

from __future__ import annotations

import hashlib

import pytest
from pg_kit import cluster  # noqa: F401  (skips this module where PostgreSQL cannot run)
from release_kit import SCOPE, TEXT
from test_issuer_service import TOKEN, asker, issuer, make_config, now, start, with_tls
from test_release_rehearsal import (
    open_rehearsal,  # skips this module where the timestamp authority cannot run
)


@pytest.fixture
def system(tmp_path, cluster, monkeypatch):
    """The shipped release service, asking THIS status service, with grants fetched from THIS issuer over HTTPS."""
    built = {}

    def our_status(directory, status_key, trust_root_file):
        config = make_config(directory, trust_root_file)
        ca = with_tls(directory / "status-tls", config, "status")
        server = issuer.status_server(issuer.StatusService(config, status_key.private))
        built.update(config=config, directory=directory)

        def close():
            server.shutdown()
            server.server_close()

        return start(server), ca, server, close

    opened = open_rehearsal(tmp_path, cluster, monkeypatch, make_status=our_status)
    world = next(opened)
    config = built["config"]
    ca = with_tls(built["directory"] / "grant-tls", config, "grant")
    server = issuer.grant_server(issuer.GrantService(config, world.grant_key.private))
    url = start(server)

    world.get_grant = lambda release_id: asker.request_grant(
        url, TOKEN, release_id=release_id, scope=SCOPE, text=TEXT, identity=world.identity, cafile=ca)
    world.release = lambda release_id, grant: world.client.release(
        world.sock, release_id=release_id, scope=SCOPE, text=TEXT, grant=grant, identity=world.identity)
    world.issuer_state = issuer.State(config["state"])
    yield world
    server.shutdown()
    server.server_close()
    next(opened, None)


def test_a_grant_from_this_issuer_releases_through_zts(system):
    answer = system.release("rel-1", system.get_grant("rel-1"))
    assert answer["released"] is True and answer["outcome"] == "delivered", answer
    assert system.receiver.held == {hashlib.sha256(TEXT.encode()).hexdigest()}


def test_a_grant_revoked_after_it_was_issued_releases_nothing(system):
    grant = system.get_grant("rel-1")
    system.issuer_state.revoke("release-id", "rel-1", now().timestamp())
    answer = system.release("rel-1", grant)
    assert answer["released"] is False and answer["reason_code"] == "GRANT_REVOKED", answer
    assert system.receiver.held == set()
