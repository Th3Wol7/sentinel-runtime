from sentinel_agent import hostcontext, vulns


def test_classify_derives_risk_flags():
    c = hostcontext.classify({"euid": 0, "public_listener": True, "in_container": True, "cap_sys_admin": False})
    assert c["root"] and c["public_listener"] and c["in_container"]
    assert c["internet_exposed"] is None and not c["privileged"]

    # non-root but holds CAP_SYS_ADMIN -> still privileged; not internet-exposed.
    c2 = hostcontext.classify({"euid": 1000, "public_listener": False, "in_container": False, "cap_sys_admin": True})
    assert not c2["root"] and not c2["internet_exposed"] and c2["privileged"]


def test_public_listener_detection_from_proc_net_tcp():
    header = "  sl  local_address rem_address   st\n"
    public = header + "   0: 00000000:1F90 00000000:0000 0A\n"  # 0.0.0.0:8080 LISTEN
    local = header + "   0: 0100007F:1F90 00000000:0000 0A\n"   # 127.0.0.1 LISTEN
    established = header + "   0: 00000000:1F90 0A000001:ABCD 01\n"  # not LISTEN
    assert hostcontext.has_public_listener(public)
    assert not hostcontext.has_public_listener(local)
    assert not hostcontext.has_public_listener(established)


def test_host_context_raises_the_risk_score():
    base = vulns.risk_score("HIGH", loaded=True, epss=0.2, kev=False, reachable=True)
    exposed = vulns.risk_score(
        "HIGH", loaded=True, epss=0.2, kev=False, reachable=True,
        context={"internet_exposed": True, "root": True, "privileged": True},
    )
    assert exposed > base and exposed <= 100.0


def test_listener_must_belong_to_the_target():
    table = """0: 00000000:1F90 00000000:0000 0A 0 0 0 0 0 101
1: 0100007F:0050 00000000:0000 0A 0 0 0 0 0 102"""
    assert hostcontext._listeners(table, {"102"}) == ([80], False)
    assert hostcontext._listeners(table, {"101"}) == ([8080], True)
    assert hostcontext._listeners(table, set()) == ([], False)
