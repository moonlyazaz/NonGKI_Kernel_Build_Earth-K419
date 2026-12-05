#!/usr/bin/env python3
"""Spoof uname release to 5.10.x for netbpfload / bpfloader / netd.

Those Android processes refuse to load eBPF programs on kernels older than
5.10, so we report a 5.10.x release string to them only.

Usage: python3 apply_uname_spoof.py <kernel>/sys.c
"""
import re
import sys

HELPERS = r"""static bool uname_spoof_wanted(void)
{
	static const char * const comms[] = {
		"netbpfload", "bpfloader", "netd",
	};
	const char *leader = current->group_leader->comm;
	int i;

	for (i = 0; i < ARRAY_SIZE(comms); i++)
		if (!strncmp(current->comm, comms[i], TASK_COMM_LEN) ||
		    !strncmp(leader, comms[i], TASK_COMM_LEN))
			return true;
	return false;
}

static void uname_spoof_release(char *release, size_t len)
{
	char buf[__NEW_UTS_LEN + 1];
	const char *tail = release;
	unsigned int major, minor;
	int dots = 0;

	if (sscanf(release, "%u.%u", &major, &minor) != 2)
		return;
	if (major > 5 || (major == 5 && minor >= 10))
		return;
	while (*tail && dots < 2) {
		if (*tail == '.')
			dots++;
		tail++;
	}
	if (dots < 2)
		return;
	if (snprintf(buf, sizeof(buf), "5.10.%s", tail) >= (int)sizeof(buf))
		return;
	snprintf(release, len, "%s", buf);
}

"""


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: apply_uname_spoof.py <kernel>/sys.c")
    path = sys.argv[1]
    with open(path, "r") as f:
        c = f.read()

    if "uname_spoof_wanted" in c:
        print("[=] uname spoof already present in " + path)
        return

    if "SYSCALL_DEFINE1(newuname" not in c:
        sys.exit("[!] newuname syscall not found in " + path)

    idx = c.index("SYSCALL_DEFINE1(newuname")
    c = c[:idx] + HELPERS + c[idx:]

    pat = re.compile(
        r"(SYSCALL_DEFINE1\(newuname.*?up_read\(&uts_sem\);\n)"
        r"(\n\tif \(copy_to_user\(name, &tmp, sizeof\(tmp\)\)\))",
        re.S)
    m = pat.search(c)
    if not m:
        sys.exit("[!] newuname copy_to_user anchor not found in " + path)

    call = ("\n\tif (uname_spoof_wanted())\n"
            "\t\tuname_spoof_release(tmp.release, sizeof(tmp.release));\n")
    c = c[:m.start()] + m.group(1) + call + m.group(2) + c[m.end():]

    with open(path, "w") as f:
        f.write(c)
    print("[+] uname spoof patched into " + path)


if __name__ == "__main__":
    main()
