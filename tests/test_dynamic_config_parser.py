"""Exercise production load_config() with a real INI containing >128 entries."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]

class DynamicConfigParser(unittest.TestCase):
    def test_real_parser_loads_more_than_128_rules_and_exceptions(self):
        cc = shutil.which("cc")
        self.assertIsNotNone(cc)
        main_c = (ROOT / "main.c").as_posix()

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "ps5").mkdir()
            (root / "ps5" / "kernel.h").write_text(
                "#pragma once\n#include <sys/types.h>\n"
                "int kernel_set_ucred_authid(pid_t, long long);\n",
                encoding="utf-8",
            )
            (root / "ps5" / "klog.h").write_text(
                "#pragma once\nvoid klog_printf(const char *, ...);\n",
                encoding="utf-8",
            )

            ini = root / "large.ini"
            rules = [f"rule-{i:03d}.example.test=0.0.0.0" for i in range(4096)]
            exceptions = [f"except-{i:03d}.example.test" for i in range(4096)]
            body = (
                "[general]\n"
                "bind=127.0.0.1\n"
                "bind6=::1\n"
                "[upstream]\n"
                "server=76.76.2.0\n"
                "[overrides]\n" + "\n".join(rules) + "\n"
                "[exceptions]\n" + "\n".join(exceptions) + "\n"
            )
            self.assertLess(len(body.encode()), 4096 * 1024)
            ini.write_text(body, encoding="utf-8")

            harness = root / "parser.c"
            harness.write_text(textwrap.dedent(f"""
                #define _GNU_SOURCE
                #define PLATFORM_PS5 1
                #ifndef SYS_thr_set_name
                #define SYS_thr_set_name 9999
                #endif
                #include <stdlib.h>
                #include <errno.h>
                static long fail_after = -1;
                static size_t allocations = 0;
                static void *test_realloc(void *ptr, size_t size) {{
                    ++allocations;
                    if (fail_after == 0) {{
                        errno = ENOMEM;
                        return NULL;
                    }}
                    if (fail_after > 0) --fail_after;
                    return realloc(ptr, size);
                }}
                #define realloc test_realloc
                #define main nanodns_payload_main
                #include "{main_c}"
                #undef main
                #undef realloc

                int main(int argc, char **argv) {{
                    if (argc != 4) return 90;
                    size_t expected_rules = strtoul(argv[2], NULL, 10);
                    size_t expected_exceptions = strtoul(argv[3], NULL, 10);
                    app_config_t cfg = {{0}};
                    if (expected_rules >= 9100 && expected_rules <= 9110)
                        fail_after = (long)(expected_rules - 9100);
                    int rc = load_config(argv[1], &cfg);
                    if (expected_rules >= 9100 && expected_rules <= 9110) {{
                        if (rc == 0 || errno != ENOMEM) return 50;
                        size_t before = allocations;
                        config_enter_safeguard(&cfg);
                        if (!cfg.policy_safeguard || cfg.upstream_count ||
                            cfg.rules || cfg.exceptions || cfg.rule_count ||
                            cfg.exception_count || cfg.rule_capacity ||
                            cfg.exception_capacity || allocations != before) return 51;
                        config_release(&cfg);
                        return 0;
                    }}
                    if (expected_rules < 9000 && (expected_rules > MAX_RULES || expected_exceptions > MAX_EXCEPTIONS)) {{
                        if (rc != 0 || !cfg.policy_safeguard || cfg.upstream_count) return 19;
                        if (cfg.rule_count != (expected_rules > MAX_RULES ? MAX_RULES : expected_rules)) return 20;
                        if (cfg.exception_count != (expected_exceptions > MAX_EXCEPTIONS ? MAX_EXCEPTIONS : expected_exceptions)) return 23;
                        if (cfg.excess_rules != (expected_rules > MAX_RULES ? expected_rules - MAX_RULES : 0)) return 24;
                        if (cfg.excess_exceptions != (expected_exceptions > MAX_EXCEPTIONS ? expected_exceptions - MAX_EXCEPTIONS : 0)) return 25;
                        config_release(&cfg);
                        return 0;
                    }}
                    if (expected_rules == 9000) return 99;
                    if (expected_rules == 9001) {{
                        if (rc != 0 || !cfg.input_truncated || !cfg.policy_safeguard || cfg.upstream_count || cfg.rule_count != 1) return 40;
                        if (strcmp(cfg.rules[0].mask, "first.example.test")) return 41;
                        config_release(&cfg);
                        return 0;
                    }}
                    if (expected_rules == 9002) {{
                        if (rc == 0) return 42;
                        config_enter_safeguard(&cfg);
                        if (!cfg.policy_safeguard || cfg.upstream_count || cfg.rules || cfg.exceptions) return 43;
                        config_release(&cfg);
                        return 0;
                    }}
                    if (rc != 0) return 10;
                    if (cfg.rule_count != expected_rules) return 11;
                    if (cfg.exception_count != expected_exceptions) return 12;
                    if (expected_rules == 2 && expected_exceptions == 0) {{
                        const override_rule_t *r = effective_override(&cfg, "order.example.test");
                        if (!r || strcmp(r->text, "192.0.2.1")) return 21;
                        if (effective_override(&cfg, "commented.example.test")) return 22;
                    }}
                    if (expected_rules == 3 && expected_exceptions == 1) {{
                        if (strcmp(cfg.rules[0].mask, "first.example.test")) return 30;
                        if (strcmp(cfg.rules[1].mask, "middle.example.test")) return 31;
                        if (strcmp(cfg.rules[2].mask, "last.example.test")) return 32;
                        if (strcmp(cfg.exceptions[0].mask, "valid.example.test")) return 33;
                        if (cfg.warning_count < 6) return 34;
                    }}
                    if (cfg.rule_capacity < cfg.rule_count) return 13;
                    if (cfg.exception_capacity < cfg.exception_count) return 14;
                    if (expected_rules == MAX_RULES && strcmp(cfg.rules[MAX_RULES-1].mask, "rule-4095.example.test")) return 15;
                    if (expected_exceptions == MAX_EXCEPTIONS && strcmp(cfg.exceptions[MAX_EXCEPTIONS-1].mask, "except-4095.example.test")) return 16;
                    config_release(&cfg);
                    if (cfg.rules || cfg.exceptions) return 17;
                    return 0;
                }}
            """), encoding="utf-8")

            exe = root / "parser"
            build = subprocess.run(
                [
                    cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function", "-Wno-unused-variable",
                    "-ffunction-sections", "-fdata-sections",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    "-I", str(root), str(harness),
                    "-Wl,--gc-sections", "-o", str(exe),
                ],
                text=True, capture_output=True,
            )
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                [str(exe), str(ini), "4096", "4096"],
                text=True, capture_output=True,
                env={"ASAN_OPTIONS": "detect_leaks=1",
                     "UBSAN_OPTIONS": "halt_on_error=1"},
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

            profile = ROOT / "nanodns4096.ini"
            actual_count = sum(1 for line in profile.read_text(encoding="utf-8").splitlines() if line.endswith("=0.0.0.0"))
            for path, nr, ne in [(profile, actual_count, 0)]:
                run = subprocess.run([str(exe), str(path), str(nr), str(ne)], text=True, capture_output=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            # Valid comments are ignored and the first matching rule wins.
            ini.write_text("[overrides]\n#commented.example.test=0.0.0.0\n"
                           ";commented.example.test=0.0.0.0\n"
                           "order.example.test=192.0.2.1\n"
                           "order.*.test=0.0.0.0\n", encoding="utf-8")
            run = subprocess.run([str(exe), str(ini), "2", "0"], text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            # Real parser: BOM, CRLF, inline comments, malformed rules,
            # overlong physical lines, binary bytes, and EOF without newline.
            ini.write_bytes(
                b"\xef\xbb\xbf[overrides] # valid section\r\n"
                b"  # ignored.example.test=0.0.0.0\r\n"
                b"  ; ignored2.example.test=0.0.0.0\r\n"
                b"first.example.test=0.0.0.0 # inline\r\n"
                b"invalid mask.example.test=0.0.0.0\n"
                b"bad@mask.example.test=0.0.0.0\n"
                b"missing-equals\n"
                b"invalid-ip.example.test=not-an-ip\n"
                b"empty.example.test=\n"
                + b"x" * 511 + b"suffix.example.test=0.0.0.0\n"
                + b"nul.example.test=0.0.0.0\x00hidden\n"
                + b"control.example.test=0.0.0.0\x01\n"
                + b"#" + b"x" * 700 + b"\n"
                + b"middle.example.test=0.0.0.0 ; inline\n"
                + b"[exceptions] trailing-junk\n"
                + b"wrong-section.example.test=0.0.0.0\n"
                + b"[exceptions] ; valid section\n"
                + b"bad exception.example.test\n"
                + b"valid.example.test\n"
                + b"[overrides]\n"
                + b"last.example.test=0.0.0.0"
            )
            run = subprocess.run([str(exe), str(ini), "3", "1"],
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            # Retain exactly the first bounded rules and enter local-only mode on overflow.
            for suffix, nr, ne in [(body.replace("[exceptions]", "overflow.example.test=0.0.0.0\n[exceptions]"), 4097, 4096), (body + "overflow.example.test\n", 4096, 4097)]:
                ini.write_text(suffix, encoding="utf-8")
                run = subprocess.run([str(exe), str(ini), str(nr), str(ne)], text=True, capture_output=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

            ini.write_bytes(b"[overrides]\nfirst.example.test=0.0.0.0\n"
                            + b"#" + b"x" * (4096 * 1024) + b"\n"
                            + b"late.example.test=0.0.0.0\n")
            run = subprocess.run([str(exe), str(ini), "9001", "0"],
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            # Inject allocation failures during actual rule and exception
            # growth; the recovery path must not allocate again.
            ini.write_text(body, encoding="utf-8")
            for failure in (0, 1, 4, 9, 10):
                with self.subTest(failure_after=failure):
                    run = subprocess.run(
                        [str(exe), str(ini), str(9100 + failure), "0"],
                        text=True, capture_output=True,
                        env={"ASAN_OPTIONS": "detect_leaks=1",
                             "UBSAN_OPTIONS": "halt_on_error=1"},
                    )
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            missing = root / "missing.ini"
            link = root / "symlink.ini"
            link.symlink_to(ini)
            for unsafe in (missing, link, root):
                run = subprocess.run([str(exe), str(unsafe), "9002", "0"],
                                     text=True, capture_output=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

if __name__ == "__main__":
    unittest.main()
