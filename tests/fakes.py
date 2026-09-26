"""Shared libpince fakes for unit tests (duck-typed against PINCE 0.10.2 APIs)."""

from types import SimpleNamespace

# libpince typedefs values, verified against the extracted PINCE 0.10.2 source
INFERIOR_RUNNING = 1
INFERIOR_STOPPED = 2
ATTACH_SUCCESSFUL = 2
ATTACH_ALREADY_DEBUGGING = 4
ATTACH_PERM_DENIED = 6
TOGGLE_ATTACHED = 1
TOGGLE_DETACHED = 2
STOP_REASON_PAUSE = 1


class FakeDebugcore:
    """Mimics libpince.debugcore's module-level globals and lifecycle calls."""

    def __init__(self) -> None:
        self.gdb_initialized = False
        self.currentpid = -1
        self.inferior_status = -1
        self.driving_inferior = False
        self.stop_reason = None
        self.calls: list[tuple] = []
        self.attach_result = ATTACH_SUCCESSFUL
        self.toggle_result = TOGGLE_DETACHED
        self.interrupt_result = True
        self.create_result = True

    # --- lifecycle ---
    def init_gdb(self, gdb_path: str) -> bool:
        self.calls.append(("init_gdb", gdb_path))
        self.gdb_initialized = True
        return True

    def attach(self, pid):
        self.calls.append(("attach", pid))
        if self.attach_result == ATTACH_SUCCESSFUL:
            self.gdb_initialized = True
            self.currentpid = pid
            self.inferior_status = INFERIOR_STOPPED
        return self.attach_result

    def create_process(self, process_path, args="", ld_preload_path=""):
        self.calls.append(("create_process", process_path, args))
        if self.create_result:
            self.gdb_initialized = True
            self.currentpid = 4242
            self.inferior_status = INFERIOR_STOPPED
        return self.create_result

    def detach(self):
        self.calls.append(("detach",))
        self.currentpid = -1
        self.inferior_status = -1
        self.stop_reason = None

    def toggle_attach(self):
        self.calls.append(("toggle_attach",))
        if self.toggle_result == TOGGLE_DETACHED:
            self.inferior_status = INFERIOR_RUNNING  # phase-out: target runs free
            return TOGGLE_DETACHED
        return TOGGLE_ATTACHED

    # --- run control ---
    def interrupt_inferior(self, interrupt_reason=None):
        self.calls.append(("interrupt_inferior", interrupt_reason))
        self.inferior_status = INFERIOR_STOPPED
        self.stop_reason = interrupt_reason
        return self.interrupt_result

    def continue_inferior(self):
        self.calls.append(("continue_inferior",))
        self.inferior_status = INFERIOR_RUNNING

    def step_instruction(self):
        self.calls.append(("step_instruction",))

    def step_over_instruction(self):
        self.calls.append(("step_over_instruction",))

    def execute_till_return(self):
        self.calls.append(("execute_till_return",))


class FakeUtils:
    def __init__(self, processes=None) -> None:
        self.processes = processes or [
            ("100", "kazah", "sleep"),
            ("200", "kazah", "chrome"),
            ("201", "kazah", "chrome"),
            ("300", "root", "systemd"),
        ]

    def get_process_list(self):
        return list(self.processes)

    def search_processes(self, name_or_pid):
        needle = str(name_or_pid).lower()
        return [
            (pid, user, name)
            for pid, user, name in self.processes
            if needle in name.lower() or needle == pid
        ]

    def get_process_name(self, pid):
        for pid_str, _user, name in self.processes:
            if pid_str == str(pid):
                return name
        return ""


def make_fake_pince(**extra) -> SimpleNamespace:
    """A PinceRuntime stand-in for unit tests."""
    return SimpleNamespace(debugcore=FakeDebugcore(), utils=FakeUtils(), **extra)
