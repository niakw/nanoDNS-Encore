from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
class ListenerShutdown(unittest.TestCase):
    def test_stop_checks_and_debug_only_startup_inventory(self):
        s=(ROOT/"main.c").read_text().split("main(void) {",1)[1]
        self.assertIn("poll(pfds, poll_count, 100)",s)
        self.assertIn("if(!g_running) break;",s)
        self.assertIn("SERVER_LISTENER_COUNT && g_running",s)
        self.assertIn("cfg.rule_count && g_running",s)
        self.assertIn("if(cfg.debug_enabled)",s)
        self.assertNotIn("sleep(1);",s)

    def test_signal_evidence_is_deferred_to_normal_context(self):
        src=(ROOT/"main.c").read_text()
        handler=src.split("on_signal(int signo) {",1)[1].split("}",1)[0]
        self.assertIn("g_stop_signal = signo;",handler)
        self.assertIn("g_running = 0;",handler)
        self.assertNotIn("log",handler)
        self.assertIn("static volatile sig_atomic_t g_stop_signal = 0;",src)
        main=src.split("main(void) {",1)[1]
        cleanup=main.split("shutdown:",1)[1]
        self.assertLess(cleanup.index('log_stop_phase("STOP_BEGIN"'),
                        cleanup.index("invalidate_server_listener"))
        self.assertLess(cleanup.index("net_fini();"),
                        cleanup.index('log_stop_phase("STOP_RETURN"'))
        self.assertLess(cleanup.index('log_stop_phase("STOP_RETURN"'),
                        cleanup.index("logger_fini();"))
        for stage in ("before-lock","before-config","before-privilege-init","before-network-init"):
            self.assertIn(f'log_stop_phase("STOP_RETURN", "{stage}")',main)

    def test_real_signals_recorded_without_network(self):
        import subprocess
        import tempfile
        src=(ROOT/"main.c").read_text()
        start=src.index("static void\non_signal(int signo)")
        end=src.index("\nint\nmain(void)",start)
        harness=r"""#include <signal.h>
#include <stdio.h>
#include <stdarg.h>
static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_stop_signal = 0;
static void log_printf(const char *fmt, ...) {
    va_list ap; va_start(ap,fmt); vprintf(fmt,ap); va_end(ap);
}
"""+src[start:end]+r"""
int main(void) {
    const int signals[]={SIGINT,SIGTERM};
    log_stop_phase("STOP_RETURN","unknown");
    for(unsigned i=0;i<sizeof(signals)/sizeof(signals[0]);++i) {
        g_running=1;
        g_stop_signal=0;
        if(signal(signals[i],on_signal)==SIG_ERR) return 1;
        if(raise(signals[i])!=0 || g_running || g_stop_signal!=signals[i]) return 2;
        log_stop_phase("STOP_BEGIN","host-test");
        log_stop_phase("STOP_RETURN","host-test");
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            c=p/"signals.c"
            exe=p/"signals"
            c.write_text(harness)
            subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",
                            str(c),"-o",str(exe)],check=True)
            out=subprocess.check_output([str(exe)],text=True)
            self.assertEqual(len(out.splitlines()),5)
            self.assertEqual(out.count("(SIGINT)"),2)
            self.assertEqual(out.count("(SIGTERM)"),2)
            self.assertIn("signal=0 (UNKNOWN)",out)
            self.assertEqual(out.count("power-transition=UNVERIFIED"),5)

class StartupRecoveryContractTests(unittest.TestCase):
 def test_bounded_socket_retry_and_cleanup_on_failed_network_init(self):
  src=(ROOT/"main.c").read_text(encoding="utf-8")
  self.assertIn("startup_dns_socket_retryable(int err)",src)
  for token in ("case ENOMEM:","case ENOBUFS:","case EADDRNOTAVAIL:"):
   self.assertIn(token,src)
  self.assertIn("runtime-state=NETWORK_INIT_RETRY",src)
  self.assertIn("runtime-state=LISTENER_RETRY",src)
  self.assertIn("if(network_initialized)",src)
  self.assertIn("network_initialized = true;",src)
  self.assertIn("bool first_ipv4_notification_sent = false;",src)
  self.assertIn("listener->last_error = errno;",src)
  self.assertIn("duplicate/invalid binding",src)
