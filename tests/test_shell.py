import unittest

from sshhoneypot.shell import initial_context, prompt, run_command


class ShellTests(unittest.TestCase):
    def setUp(self):
        self.root = initial_context("root", "srv")

    def test_whoami(self):
        output, _ = run_command("whoami", self.root)
        self.assertEqual(output, "root")

    def test_id_root(self):
        output, _ = run_command("id", self.root)
        self.assertIn("uid=0(root)", output)

    def test_prompt_at_home(self):
        self.assertEqual(prompt(self.root), "root@srv:~# ")

    def test_cd_changes_cwd_and_prompt(self):
        _, context = run_command("cd /tmp", self.root)
        self.assertEqual(context.cwd, "/tmp")
        self.assertEqual(prompt(context), "root@srv:/tmp# ")

    def test_cd_unknown_path(self):
        output, context = run_command("cd /no-existe", self.root)
        self.assertIn("No such file or directory", output)
        self.assertEqual(context.cwd, self.root.cwd)

    def test_non_root_user(self):
        context = initial_context("analista", "srv")
        output, _ = run_command("id", context)
        self.assertIn("uid=1000(analista)", output)
        self.assertEqual(prompt(context), "analista@srv:~$ ")

    def test_cat_passwd_contains_root(self):
        output, _ = run_command("cat /etc/passwd", self.root)
        self.assertIn("root:x:0:0:", output)

    def test_shadow_denied_for_non_root(self):
        context = initial_context("analista", "srv")
        output, _ = run_command("cat /etc/shadow", context)
        self.assertIn("Permission denied", output)

    def test_unknown_command(self):
        output, _ = run_command("mimikatz", self.root)
        self.assertEqual(output, "bash: mimikatz: command not found")

    def test_no_real_execution(self):
        output, _ = run_command("echo hola", self.root)
        self.assertEqual(output, "hola")

    def test_wget_never_fetches(self):
        output, _ = run_command("wget http://example.com/x.sh", self.root)
        self.assertIn("unable to resolve", output)

    def test_malformed_quotes_do_not_crash(self):
        output, _ = run_command("echo 'sin cerrar", self.root)
        self.assertIsInstance(output, str)


if __name__ == "__main__":
    unittest.main()
