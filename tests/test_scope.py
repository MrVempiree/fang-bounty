import unittest

from fang_bounty.scope import parse_scope


class TestScopeParsing(unittest.TestCase):
    def test_json_scope(self):
        scope = parse_scope(
            '{"assets": ["*.example.com", "api.example.com"],'
            ' "exclusions": ["admin.example.com"]}'
        )
        self.assertTrue(scope.is_in_scope("api.example.com"))
        self.assertTrue(scope.is_in_scope("shop.example.com"))
        self.assertFalse(scope.is_in_scope("admin.example.com"))
        self.assertFalse(scope.is_in_scope("other.org"))

    def test_yaml_like_scope(self):
        scope = parse_scope(
            "assets:\n  - *.example.com\n  - api.example.com\n"
            "exclusions:\n  - admin.example.com\n"
        )
        self.assertEqual(scope.assets, ["*.example.com", "api.example.com"])
        self.assertEqual(scope.exclusions, ["admin.example.com"])
        self.assertTrue(scope.is_in_scope("https://api.example.com/v1/users"))
        self.assertFalse(scope.is_in_scope("https://admin.example.com/login"))

    def test_exclusion_wins_over_wildcard(self):
        scope = parse_scope("assets: *.example.com\nexclusions: admin.example.com\n")
        self.assertFalse(scope.is_in_scope("admin.example.com"))
        self.assertTrue(scope.is_in_scope("www.example.com"))

    def test_empty_scope_matches_nothing(self):
        scope = parse_scope("")
        self.assertFalse(scope.is_in_scope("example.com"))

    def test_string_assets_are_one_asset_not_characters(self):
        # Regression: a string "assets" value was iterated character by
        # character, so "*.example.com" became "*", ".", "e", ... and
        # matched nothing.
        scope = parse_scope('{"assets": "*.example.com", "exclusions": "admin.example.com"}')
        self.assertEqual(scope.assets, ["*.example.com"])
        self.assertEqual(scope.exclusions, ["admin.example.com"])
        self.assertTrue(scope.is_in_scope("api.example.com"))
        self.assertFalse(scope.is_in_scope("admin.example.com"))

    def test_non_object_scope_json_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_scope('["*.example.com"]')


if __name__ == "__main__":
    unittest.main()
