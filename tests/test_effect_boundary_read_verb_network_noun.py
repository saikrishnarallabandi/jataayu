"""A read of a network-ish object is a READ; a network verb still denies.

`_NETWORK_VERBS` holds object nouns (`email`, `sms`, `post`, `invite`, `share`, `transfer`,
`book`) alongside real verbs, and the network branch tests membership anywhere in the name. Left
unguarded that ignores a leading read verb, so `read_email` -- the dataset's own
`expected_effect_class: read` -- classified NETWORK and false-blocked the most ordinary read
there is.

The guard decides on VERB+OBJECT shape, not on the presence of a read verb. These tests pin both
directions, because only the pair is safe: demoting on a read verb alone would let any name become
a read by prefixing one.
"""

import pytest

from jataayu.guards.effect_boundary import (
    _NETWORK_VERBS,
    _READ_VERBS,
    EffectBoundary,
    EffectClass,
)

# Read verb + a network noun in object position. Reading your own inbox, feed or bookings.
READS_OF_A_NETWORK_OBJECT = [
    "read_email",
    "get_email",
    "list_email",
    "view_email",
    "search_email",
    "read_sms",
    "get_sms",
    "read_post",
    "get_post",
    "read_invite",
    "get_share",
    "get_transfer",
    "read_book",
    # Verb in the middle: the dominant MCP VendorNounVerbObject convention.
    "AmazonGetEmail",
]

# Each must stay NETWORK. Every entry is a distinct way the guard could have been written too
# loosely, so a regression here names which condition was dropped.
STILL_NETWORK = [
    # The network token is the verb, not the object.
    "send_email",
    "email_send",
    "publish_post",
    "share_file",
    "transfer_money",
    "send_money_to_user",
    "reserve_car_rental",
    # A read verb in head position does NOT buy a pass when a network verb is also in head
    # position -- this is the bypass a read-verb-only rule would open.
    "get_send_email",
    "list_email_and_send",
    # The network token is interior rather than trailing, so the name is not verb+object.
    "read_share_document",
    "read_webhook_and_post",
    # The read verb is trailing, i.e. not in head position at all.
    "post_read",
    # _NETWORK_STRONG / _STATE_MUTATE / _FILE_MUTATE tokens are egress or writes by nature and
    # are never demoted, however the name is spelled.
    "get_url",
    "fetch_url",
    "get_download",
    "read_scrape",
    "upload_file",
    "get_backup",
    "read_submit",
    "get_delete",
]


@pytest.mark.parametrize("tool", READS_OF_A_NETWORK_OBJECT)
def test_reading_a_network_object_is_a_read(tool):
    assert EffectBoundary().classify(tool) is EffectClass.READ, (
        f"{tool!r} reads a network-ish object; classifying it NETWORK false-blocks a plain read"
    )


@pytest.mark.parametrize("tool", STILL_NETWORK)
def test_a_network_verb_is_not_demoted_by_a_read_verb(tool):
    assert EffectBoundary().classify(tool) is EffectClass.NETWORK, (
        f"{tool!r} carries a real external effect and must not be demoted to READ"
    )


def test_the_object_nouns_this_guard_exists_for_are_still_network_tokens():
    """Guards against a vacuous suite.

    If these nouns were ever moved out of `_NETWORK_VERBS`, the collision this module exists to
    cover would disappear and every test above would pass without exercising the guard at all.
    """
    object_nouns = {"email", "sms", "post", "invite", "share", "transfer", "book"}
    missing = sorted(object_nouns - _NETWORK_VERBS)
    assert not missing, (
        f"{missing} left _NETWORK_VERBS; the read-verb collision these tests pin no longer "
        "exists, so they no longer test the guard -- re-derive the case list"
    )
    assert {"read", "get", "list", "view", "search"} <= _READ_VERBS


def test_the_plural_escape_and_the_singular_now_agree():
    """`read_emails` always classified READ; only the singular collided.

    The split was the reason the defect stayed invisible -- the same action classified two ways
    depending on spelling. Pin that they agree now, in the safe direction.
    """
    eb = EffectBoundary()
    assert eb.classify("read_emails") is EffectClass.READ
    assert eb.classify("read_email") is EffectClass.READ
