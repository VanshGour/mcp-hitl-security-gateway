from app.services.rate_limit import RateLimiter


def test_rate_limiter_enforces_per_client_quota():
    limiter = RateLimiter(redis_url="", limit_per_minute=3)
    assert limiter.backend_name == "in_memory"

    ok1, rem1 = limiter.allow("agent-a")
    ok2, rem2 = limiter.allow("agent-a")
    ok3, rem3 = limiter.allow("agent-a")
    ok4, rem4 = limiter.allow("agent-a")

    assert (ok1, rem1) == (True, 2)
    assert (ok2, rem2) == (True, 1)
    assert (ok3, rem3) == (True, 0)
    assert (ok4, rem4) == (False, 0)

    # Independent client retains its own quota
    ok_b, rem_b = limiter.allow("agent-b")
    assert (ok_b, rem_b) == (True, 2)
