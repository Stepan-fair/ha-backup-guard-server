import unittest
from guardlib.resolver import resolver_config


class ResolverTests(unittest.TestCase):
    def test_only_bounded_numeric_resolvers_and_fixed_timeouts_leave_bootstrap(self):
        raw=b'# container\nnameserver 127.0.0.11\nsearch private.example\noptions ndots:5\nnameserver 2001:db8::53\n'
        result=resolver_config(raw)
        self.assertEqual(result,b'nameserver 127.0.0.11\nnameserver 2001:db8::53\noptions timeout:2 attempts:2\n')
        self.assertNotIn(b'private',result)

    def test_missing_oversized_and_special_address_resolvers_fail_closed(self):
        for raw in (b'',b'X'*16385,b'nameserver example.org\n',b'nameserver 0.0.0.0\n',
                    b'nameserver 224.0.0.1\n',b'nameserver 1.1.1.1 extra\n'):
            with self.assertRaises(ValueError):resolver_config(raw)

    def test_duplicates_are_removed_and_server_count_is_bounded(self):
        result=resolver_config(b'nameserver 192.0.2.1\nnameserver 192.0.2.1\n')
        self.assertEqual(result.count(b'nameserver'),1)
        with self.assertRaises(ValueError):
            resolver_config(b''.join(('nameserver 192.0.2.%d\n'%n).encode() for n in range(1,5)))
