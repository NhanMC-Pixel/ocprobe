// SPDX-License-Identifier: GPL-2.0
// oc_patch: sua CO KIEM SOAT 1 hang (idx0) cua bang opp_tbl_L_e6_0 dang chay
// tren may (tim qua kallsyms). Khong tu ap dung khi insmod. Co backup + restore.
// echo "apply <freq_khz> <volt_raw_x10uV>" > /proc/oc_patch
// echo "restore" > /proc/oc_patch
// cat /proc/oc_patch  -> xem trang thai + gia tri hien tai
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/string.h>

typedef unsigned long (*kln_fn)(const char *);
typedef long (*cfk_fn)(void *, const void *, size_t);
typedef long (*ctk_fn)(void *, const void *, size_t);

static kln_fn kln;
static cfk_fn copy_from_k;
static ctk_fn copy_to_k;
static unsigned long tbl_addr;	/* dia chi opp_tbl_L_e6_0 */

static u32 orig_freq, orig_volt;	/* backup hang goc, doc 1 lan luc init */
static bool have_backup;
static bool patched;
static u32 cur_freq, cur_volt;		/* gia tri da ap dung gan nhat, neu co */

/* gioi han an toan: khong cho nhay qua xa so voi bang PRO (opp_tbl_L_e2_0) da
 * thay trong firmware: 2202000 kHz @ 111875 (x10uV). Day la gioi han cung. */
#define FREQ_MIN 2000000UL
#define FREQ_MAX 2202000UL
#define VOLT_MIN 99375UL
#define VOLT_MAX 111875UL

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
	copy_from_k = (cfk_fn)kln("copy_from_kernel_nofault");
	copy_to_k = (ctk_fn)kln("copy_to_kernel_nofault");
	if (!copy_from_k || !copy_to_k)
		return -ENOENT;
	return 0;
}

static int read_row0(u32 *freq, u32 *volt)
{
	u32 b[2];

	if (copy_from_k(b, (void *)tbl_addr, sizeof(b)))
		return -EFAULT;
	*freq = b[0];
	*volt = b[1];
	return 0;
}

static int write_row0(u32 freq, u32 volt)
{
	u32 b[2] = { freq, volt };

	return copy_to_k((void *)tbl_addr, b, sizeof(b)) ? -EFAULT : 0;
}

static int oc_show(struct seq_file *m, void *v)
{
	u32 f = 0, vlt = 0;
	int ret;

	seq_puts(m, "== oc_patch ==\n");
	seq_printf(m, "bang: opp_tbl_L_e6_0 @0x%lx (idx0, chi doc/sua idx0)\n", tbl_addr);
	if (have_backup)
		seq_printf(m, "backup goc: freq=%u kHz volt=%u (x10uV = %u.%03u mV)\n",
			   orig_freq, orig_volt, orig_volt * 10 / 1000, (orig_volt * 10) % 1000);
	else
		seq_puts(m, "backup goc: chua doc duoc\n");

	ret = read_row0(&f, &vlt);
	if (ret) {
		seq_puts(m, "trang thai hien tai: <loi doc>\n");
	} else {
		seq_printf(m, "trang thai hien tai: freq=%u kHz volt=%u (x10uV = %u.%03u mV)\n",
			   f, vlt, vlt * 10 / 1000, (vlt * 10) % 1000);
		seq_printf(m, "da patch: %s\n", (f != orig_freq || vlt != orig_volt) ? "CO" : "khong (dang goc)");
	}

	seq_puts(m, "\nCach dung:\n");
	seq_puts(m, "  echo apply <freq_khz> <volt_x10uV> > /proc/oc_patch\n");
	seq_printf(m, "    freq trong [%lu..%lu], volt trong [%lu..%lu]\n", FREQ_MIN, FREQ_MAX, VOLT_MIN, VOLT_MAX);
	seq_puts(m, "  echo restore > /proc/oc_patch\n");
	seq_puts(m, "\nCANH BAO: moi thay doi chi nam trong RAM module dang chay.\n");
	seq_puts(m, "Sau do ban tu dung scaling_max_freq / PPM nhu truoc de yeu cau\n");
	seq_puts(m, "xung moi. Neu may treo/tu khoi dong lai, reboot se tra ve goc.\n");
	return 0;
}

static int oc_open(struct inode *inode, struct file *file)
{
	return single_open(file, oc_show, NULL);
}

static ssize_t oc_write(struct file *file, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char buf[64];
	char cmd[16];
	unsigned long f = 0, vlt = 0;
	int n;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	n = sscanf(buf, "%15s %lu %lu", cmd, &f, &vlt);
	if (n < 1)
		return -EINVAL;

	if (!strcmp(cmd, "restore")) {
		if (!have_backup) {
			pr_err("oc_patch: chua co backup, khong the restore\n");
			return -EINVAL;
		}
		if (write_row0(orig_freq, orig_volt)) {
			pr_err("oc_patch: ghi restore that bai\n");
			return -EFAULT;
		}
		patched = false;
		pr_info("oc_patch: da restore ve freq=%u volt=%u\n", orig_freq, orig_volt);
		return len;
	}

	if (!strcmp(cmd, "apply")) {
		if (n != 3)
			return -EINVAL;
		if (f < FREQ_MIN || f > FREQ_MAX || vlt < VOLT_MIN || vlt > VOLT_MAX) {
			pr_err("oc_patch: gia tri ngoai gioi han an toan, tu choi\n");
			return -ERANGE;
		}
		if (write_row0((u32)f, (u32)vlt)) {
			pr_err("oc_patch: ghi apply that bai\n");
			return -EFAULT;
		}
		cur_freq = f;
		cur_volt = vlt;
		patched = true;
		pr_info("oc_patch: da apply freq=%lu kHz volt=%lu (x10uV)\n", f, vlt);
		return len;
	}

	return -EINVAL;
}

static const struct proc_ops oc_fops = {
	.proc_open = oc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
	.proc_write = oc_write,
};

static int __init oc_init(void)
{
	int ret = init_lookup();

	if (ret) {
		pr_err("oc_patch: khong lay duoc ham can thiet (%d)\n", ret);
		return ret;
	}
	tbl_addr = kln("opp_tbl_L_e6_0");
	if (!tbl_addr) {
		pr_err("oc_patch: khong tim thay opp_tbl_L_e6_0\n");
		return -ENOENT;
	}
	if (!read_row0(&orig_freq, &orig_volt)) {
		have_backup = true;
		pr_info("oc_patch: backup goc freq=%u volt=%u\n", orig_freq, orig_volt);
	} else {
		pr_err("oc_patch: khong doc duoc hang goc, se khong cho apply\n");
	}
	if (!proc_create("oc_patch", 0644, NULL, &oc_fops))
		return -ENOMEM;
	pr_info("oc_patch: san sang. Chua apply gi ca.\n");
	return 0;
}

static void __exit oc_exit(void)
{
	/* luoi an toan: neu dang patch va con backup, tra ve goc truoc khi go module */
	if (patched && have_backup) {
		if (!write_row0(orig_freq, orig_volt))
			pr_info("oc_patch: da tu dong restore luc rmmod\n");
		else
			pr_err("oc_patch: rmmod nhung restore THAT BAI - kiem tra lai!\n");
	}
	remove_proc_entry("oc_patch", NULL);
}

module_init(oc_init);
module_exit(oc_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Controlled single-row patch for opp_tbl_L_e6_0 with backup/restore");
