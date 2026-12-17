from __future__ import annotations

import unittest

from autorecon.bruteforce import (
    AuthSignal,
    LocalMockAuthenticator,
    RateLimitPolicy,
    audit_password,
    evaluate_password_policy,
    generate_candidates,
    run_lockout_test,
)


class TestDefensiveBruteforce(unittest.TestCase):
    def test_password_audit_does_not_return_secret(self):
        result = audit_password("senha-fraca")
        self.assertTrue(result.weak)
        self.assertNotIn("senha-fraca", str(result.to_dict()))

    def test_candidate_generation_is_bounded(self):
        self.assertEqual(list(generate_candidates("ab", 1, 3, limit=3)), ["a", "b", "aa"])

    def test_lockout_callback_stops_at_policy_limit(self):
        seen: list[str] = []

        def fake_auth(candidate: str) -> bool:
            seen.append(candidate)
            return False

        result = run_lockout_test(fake_auth, ["a", "b", "c"], RateLimitPolicy(max_attempts=2))
        self.assertEqual(result.attempts, 2)
        self.assertEqual(seen, ["a", "b"])

    def test_lockout_and_rate_limit_are_reported(self):
        locked = run_lockout_test(lambda _: "locked_out", ["x"])
        limited = run_lockout_test(lambda _: "rate_limited", ["x"])
        self.assertTrue(locked.locked_out)
        self.assertTrue(limited.rate_limited)

    def test_local_mock_authenticator_is_offline_and_bounded(self):
        mock_auth = LocalMockAuthenticator("ok", lockout_after=3)
        result = run_lockout_test(
            mock_auth,
            ["nope", "ok"],
            RateLimitPolicy(max_attempts=3),
        )
        self.assertTrue(result.accepted)
        self.assertEqual(mock_auth.attempts, 2)

    def test_auth_signal_and_password_policy_do_not_expose_secret(self):
        signal = AuthSignal(rate_limited=True, status_code=429, retry_after_seconds=2)
        self.assertEqual(signal.to_outcome(), "rate_limited")
        result = evaluate_password_policy("senha-super-secreta")
        self.assertGreater(result.entropy_bits_estimate, 0)
        self.assertNotIn("senha-super-secreta", str(result.to_dict()))


if __name__ == "__main__":
    unittest.main()
