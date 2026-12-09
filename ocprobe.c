// SPDX-License-Identifier: GPL-2.0
// ocprobe: module CHI DOC. Khong ghi vao bat ky bien/thanh ghi nao.
// Doc bang OPP / con tro CSRAM cua module CPU_DVFS qua kallsyms va in ra /proc/oc_probe.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>

typedef unsigned long (*kln_fn)(const char *);
typedef long (*nofault_fn)(void *, const void *, size_t);

static kln_fn kln;
static nofault_fn rd;

static int init_lookup(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int ret = register_kprobe(&kp);

	if (ret)
		return ret;
	kln = (kln_fn)kp.addr;
	unregister_kprobe(&kp);
	if (!kln)
		return -ENOENT;
	rd = (nofault_fn)kln("copy_from_kernel_nofault");
	return rd ? 0 : -ENOENT;
}

static bool rd_u64(unsigned long a, u64 *v)
{
	return a && !rd(v, (void *)a, sizeof(*v));
}

static void hexdump(struct seq_file *m, const char *name, unsigned long a, size_t len)
{
	size_t o, i, n;
	u8 b[16];

	seq_printf(m, "[%s] @%016lx len=%zu\n", name, a, len);
	if (!a) {
		seq_puts(m, "  <khong tim thay>\n");
		return;
	}
	for (o = 0; o < len; o += 16) {
		n = min_t(size_t, 16, len - o);
		if (rd(b, (void *)(a + o), n)) {
			seq_printf(m, "  +%04zx <fault>\n", o);
			return;
		}
		seq_printf(m, "  +%04zx:", o);
		for (i = 0; i < n; i++)
			seq_printf(m, " %02x", b[i]);
		seq_putc(m, '\n');
	}
}

static void dump_opp(struct seq_file *m, const char *name, u32 *ref)
{
	unsigned long a = kln(name);
	u32 t[32];
	int i;

	if (!a) {
		seq_printf(m, "[%s] khong tim thay\n", name);
		return;
	}
	if (rd(t, (void *)a, sizeof(t))) {
		seq_printf(m, "[%s] @%016lx <fault>\n", name, a);
		return;
	}
	if (ref && !memcmp(ref, t, sizeof(t))) {
		seq_printf(m, "[%s] @%016lx giong e0 (OPP0 %u kHz, %u x10uV)\n",
			   name, a, t[0], t[1]);
		return;
	}
	seq_printf(m, "[%s] @%016lx\n", name, a);
	for (i = 0; i < 16; i++)
		seq_printf(m, "  %2d: %u kHz  %u (x10uV)\n", i, t[2 * i], t[2 * i + 1]);
	if (ref)
		memcpy(ref, t, sizeof(t));
}

static const char *const ptr_syms[] = {
	"csram_base", "g_dbg_repo", "g_dbg_repo_bak", "log_repo",
	"mcucfg_base", "apmixed_base", "recordTbl", "opp_tbl_m", NULL
};

static int oc_show(struct seq_file *m, void *v)
{
	u64 csram = 0, dbg = 0, val;
	char nm[32];
	u32 ref[32] = { 0 };
	unsigned long a;
	int i;

	seq_puts(m, "== ocprobe (chi doc) ==\n\n== con tro ==\n");
	for (i = 0; ptr_syms[i]; i++) {
		a = kln(ptr_syms[i]);
		if (a && rd_u64(a, &val)) {
			seq_printf(m, "%-16s @%016lx = %016llx\n", ptr_syms[i], a, val);
			if (!strcmp(ptr_syms[i], "csram_base"))
				csram = val;
			if (!strcmp(ptr_syms[i], "g_dbg_repo"))
				dbg = val;
		} else {
			seq_printf(m, "%-16s khong doc duoc\n", ptr_syms[i]);
		}
	}
	if (csram && dbg)
		seq_printf(m, "g_dbg_repo - csram_base = 0x%llx\n", dbg - csram);

	seq_puts(m, "\n== bang OPP cum L (policy6), 7 bien the e0..e6 ==\n");
	for (i = 0; i < 7; i++) {
		snprintf(nm, sizeof(nm), "opp_tbl_L_e%d_0", i);
		dump_opp(m, nm, ref);
	}

	seq_puts(m, "\n== hexdump ==\n");
	hexdump(m, "cpu_dvfs", kln("cpu_dvfs"), 312);
	hexdump(m, "pll_ctrl", kln("pll_ctrl"), 192);
	hexdump(m, "buck_ctrl", kln("buck_ctrl"), 128);
	hexdump(m, "opp_tbl_m", kln("opp_tbl_m"), 32);
	if (dbg)
		hexdump(m, "g_dbg_repo (noi dung)", (unsigned long)dbg, 512);
	if (csram)
		hexdump(m, "csram_base (64B dau)", (unsigned long)csram, 64);
	return 0;
}

static int __init oc_init(void)
{
	int ret = init_lookup();

	if (ret) {
		pr_err("ocprobe: khong lay duoc kallsyms_lookup_name (%d)\n", ret);
		return ret;
	}
	if (!proc_create_single("oc_probe", 0444, NULL, oc_show))
		return -ENOMEM;
	pr_info("ocprobe: san sang, doc /proc/oc_probe\n");
	return 0;
}

static void __exit oc_exit(void)
{
	remove_proc_entry("oc_probe", NULL);
}

module_init(oc_init);
module_exit(oc_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Read-only probe for MediaTek CPU_DVFS tables");
