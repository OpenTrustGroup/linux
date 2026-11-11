// SPDX-License-Identifier: GPL-2.0-only
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include <asm/cpufeature.h>
#include <asm/barrier.h>
#include <asm/neon.h>
#include <asm/simd.h>
#include <asm/sysreg.h>

#define SVE_TEST_DEV_NAME "sve_test"
#define SVE_TEST_ZREGS    32U
#define SVE_TEST_MAX_VL   256U
#define SVE_TEST_DATA_MAX (SVE_TEST_ZREGS * SVE_TEST_MAX_VL)
#define SVE_TEST_OUT_LINE_BYTES   16U
#define SVE_TEST_OUT_GROUP_SEP    6U
#define SVE_TEST_OUT_REG_HDR      8U
#define SVE_TEST_OUT_REG_BYTES(vl) \
	(SVE_TEST_OUT_REG_HDR + ((vl) * 3U) + \
	 (((vl) / SVE_TEST_OUT_LINE_BYTES) * SVE_TEST_OUT_GROUP_SEP) + 2U)
#define SVE_TEST_OUT_HDR_MAX      256U
#define SVE_TEST_OUT_SECTION_MAX \
	(SVE_TEST_OUT_HDR_MAX + \
	 (SVE_TEST_ZREGS * SVE_TEST_OUT_REG_BYTES(SVE_TEST_MAX_VL)))
#define SVE_TEST_CPU_OUT_MAX \
	(SVE_TEST_OUT_HDR_MAX + (2U * SVE_TEST_OUT_SECTION_MAX))

extern u64 sve_test_fill(u8 *dst, u8 seed);

struct sve_test_phase_result {
	const char *name;
	bool is_max_phase;
	u8 *vec;
	u8 seed;
	u64 target_zcr;
	u64 applied_zcr;
	u64 vl;
	u64 bad_idx;
	u8 expected;
	u8 actual;
	int ret;
};

struct sve_test_thread_ctx {
	struct task_struct *task;
	unsigned int cpu;
	u8 *default_vec;
	u8 *max_vec;
	struct sve_test_phase_result default_res;
	struct sve_test_phase_result max_res;
	bool max_set_ok;
	bool has_result;
	unsigned long last_run;
	unsigned long last_seq;
	u8 last_seed;
};

struct sve_test_read_ctx {
	char *buf;
	size_t len;
};

static DEFINE_MUTEX(sve_test_lock);
static struct sve_test_thread_ctx *sve_test_threads;
static bool sve_test_enabled;
static bool sve_test_stopping;
static char *sve_test_out;
static size_t sve_test_out_len;
static size_t sve_test_out_max;
static unsigned long sve_test_runs;
static unsigned long sve_test_seed;
static unsigned long sve_test_seq;
static unsigned int sve_test_thread_count;
static unsigned int sve_test_vm_salt;

static const char cfg_msg[] = "kernel config does not allow kernel SVE test\n";
static const char cpu_msg[] = "SVE is not supported by the current CPU\n";

static u64 sve_test_zcr_to_vl_bytes(u64 zcr)
{
	return (((zcr & ZCR_ELx_LEN_MASK) + 1) * 16);
}

static u8 sve_test_compose_seed(unsigned long seq, unsigned int cpu,
				bool is_max_phase)
{
	u8 seed;

	/* Encode CPU id in the low nibble so seeds differ across CPU0..CPU15. */
	seed = (u8)((((u8)seq) & 0x0fU) << 4);
	seed |= (u8)(cpu & 0x0fU);
	seed ^= (u8)sve_test_vm_salt;
	if (is_max_phase)
		seed ^= 0x80U;

	return seed;
}

static void sve_test_init_vm_salt(void)
{
	u64 vmpidr = 0;
	unsigned long mix;

	if (is_hyp_mode_available())
		vmpidr = read_sysreg(vmpidr_el2);

	mix = (unsigned long)vmpidr;
	mix ^= jiffies;
	mix ^= (unsigned long)(uintptr_t)&sve_test_vm_salt;
	sve_test_vm_salt = (unsigned int)(mix & 0xffU);
}

static void sve_test_set_status_locked(const char *status)
{
	sve_test_out_len = scnprintf(sve_test_out, sve_test_out_max,
				     "status=%s\nruns=%lu\n",
				     status, sve_test_runs);
}

static u8 sve_test_expected_byte(u64 zreg, u64 lane, u8 seed)
{
	return (u8)(((u8)(seed + zreg + lane)) ^ 0x5a);
}

static const char *sve_test_gtest_result_tag(int ret)
{
	return ret ? "[  FAILED  ]" : "[       OK ]";
}

static void sve_test_format_bytes(char *out, size_t out_size,
				  const u8 *vec, u64 vl, int *len)
{
	u64 zreg;
	u64 lane;

	for (zreg = 0; zreg < SVE_TEST_ZREGS && *len < out_size - 8; zreg++) {
		*len += scnprintf(out + *len, out_size - *len, "  z%02llu: ",
				  (unsigned long long)zreg);

		for (lane = 0; lane < vl && *len < out_size - 4; lane++) {
			u64 idx = zreg * vl + lane;

			*len += scnprintf(out + *len, out_size - *len, "%02x ",
					  vec[idx]);
			if ((lane & 0xf) == 0xf && lane + 1 < vl)
				*len += scnprintf(out + *len, out_size - *len,
						  "\n       ");
		}

		if (*len < out_size - 2)
			*len += scnprintf(out + *len, out_size - *len, "\n");
	}

	if (!*len || out[*len - 1] != '\n')
		*len += scnprintf(out + *len, out_size - *len, "\n");
}

static void sve_test_format_phase_result(char *out, size_t out_size,
					 const struct sve_test_phase_result *res,
					 bool max_set_ok, int *len)
{
	u64 bad_zreg;
	u64 bad_lane;

	*len += scnprintf(out + *len, out_size - *len, "[ RUN      ] SVE.%s\n",
			  res->name);

	if (!res->is_max_phase) {
		*len += scnprintf(out + *len, out_size - *len,
				  "  seed: %02x\n"
				  "  default_zcr_el1: %#llx\n"
				  "  effective_vl_bytes: %llu\n"
				  "  effective_total_bytes: %llu\n",
				  res->seed,
				  (unsigned long long)res->applied_zcr,
				  (unsigned long long)res->vl,
				  (unsigned long long)(res->vl * SVE_TEST_ZREGS));
	} else {
		*len += scnprintf(out + *len, out_size - *len,
				  "  seed: %02x\n"
				  "  requested_max_zcr_el1: %#llx\n"
				  "  requested_max_vl_bytes: %llu\n"
				  "  actual_max_zcr_el1: %#llx\n"
				  "  effective_max_vl_bytes: %llu\n"
				  "  effective_total_bytes: %llu\n"
				  "  max_set_ok: %u\n",
				  res->seed,
				  (unsigned long long)res->target_zcr,
				  (unsigned long long)sve_test_zcr_to_vl_bytes(res->target_zcr),
				  (unsigned long long)res->applied_zcr,
				  (unsigned long long)res->vl,
				  (unsigned long long)(res->vl * SVE_TEST_ZREGS),
				  max_set_ok);
	}

	if (res->ret == -EOVERFLOW) {
		*len += scnprintf(out + *len, out_size - *len,
				  "  error: invalid effective_vl_bytes=%llu\n"
				  "%s SVE.%s\n",
				  (unsigned long long)res->vl,
				  sve_test_gtest_result_tag(res->ret),
				  res->name);
		return;
	}

	if (res->ret) {
		bad_zreg = res->bad_idx / res->vl;
		bad_lane = res->bad_idx % res->vl;
		*len += scnprintf(out + *len, out_size - *len,
				  "  mismatch_idx: %llu\n"
				  "  mismatch_zreg: %llu\n"
				  "  mismatch_lane: %llu\n"
				  "  expected: %02x\n"
				  "  actual: %02x\n",
				  (unsigned long long)res->bad_idx,
				  (unsigned long long)bad_zreg,
				  (unsigned long long)bad_lane,
				  res->expected, res->actual);
		*len += scnprintf(out + *len, out_size - *len, "  actual_bytes:\n");
		sve_test_format_bytes(out, out_size, res->vec, res->vl, len);
	}
	*len += scnprintf(out + *len, out_size - *len, "%s SVE.%s\n",
			  sve_test_gtest_result_tag(res->ret), res->name);
}

static void sve_test_build_report_locked(void)
{
	unsigned int cpu;
	unsigned int suite_count = 0;
	unsigned int total_tests = 0;
	unsigned int passed_tests = 0;
	unsigned int failed_tests = 0;
	int len = 0;

	if (!sve_test_out || !sve_test_out_max)
		return;

	for (cpu = 0; cpu < nr_cpu_ids; cpu++) {
		struct sve_test_thread_ctx *ctx = &sve_test_threads[cpu];

		if (!ctx->task || !ctx->has_result)
			continue;

		suite_count++;
		total_tests += 2;
		passed_tests += (!ctx->default_res.ret) + (!ctx->max_res.ret);
	}

	if (!suite_count) {
		sve_test_out_len = scnprintf(sve_test_out, sve_test_out_max,
					     "status=%s\nruns=%lu\n",
					     sve_test_enabled ? "starting" : "not-running",
					     sve_test_runs);
		return;
	}

	failed_tests = total_tests - passed_tests;

	len += scnprintf(sve_test_out + len, sve_test_out_max - len,
			 "[==========] Running %u tests from %u test suites.\n",
			 total_tests, suite_count);

		for (cpu = 0; cpu < nr_cpu_ids && len < sve_test_out_max - 256; cpu++) {
			struct sve_test_thread_ctx *ctx = &sve_test_threads[cpu];

			if (!ctx->task || !ctx->has_result) {
				continue;
			}

			len += scnprintf(sve_test_out + len, sve_test_out_max - len,
					 "[----------] 2 tests from SVE.CPU%u "
					 "(run_id=%lu seq=%lu seed=%02x vm_salt=%#x zregs=%u)\n",
					 cpu, ctx->last_run, ctx->last_seq, ctx->last_seed,
					 sve_test_vm_salt,
					 SVE_TEST_ZREGS);
			sve_test_format_phase_result(sve_test_out, sve_test_out_max,
						     &ctx->default_res, ctx->max_set_ok, &len);
			sve_test_format_phase_result(sve_test_out, sve_test_out_max,
						     &ctx->max_res, ctx->max_set_ok, &len);
		}

	len += scnprintf(sve_test_out + len, sve_test_out_max - len,
			 "[==========] %u tests from %u test suites ran.\n"
			 "[  PASSED  ] %u tests.\n",
			 total_tests, suite_count, passed_tests);

	if (failed_tests) {
		len += scnprintf(sve_test_out + len, sve_test_out_max - len,
				 "[  FAILED  ] %u tests, listed below:\n",
				 failed_tests);

		for (cpu = 0; cpu < nr_cpu_ids && len < sve_test_out_max - 128; cpu++) {
			struct sve_test_thread_ctx *ctx = &sve_test_threads[cpu];

			if (!ctx->task || !ctx->has_result)
				continue;

			if (ctx->default_res.ret)
				len += scnprintf(sve_test_out + len,
						 sve_test_out_max - len,
						 "[  FAILED  ] SVE.CPU%u.%s\n",
						 cpu, ctx->default_res.name);
			if (ctx->max_res.ret)
				len += scnprintf(sve_test_out + len,
						 sve_test_out_max - len,
						 "[  FAILED  ] SVE.CPU%u.%s\n",
						 cpu, ctx->max_res.name);
		}
	}

	sve_test_out_len = len;
}

static int sve_test_validate_bytes(const u8 *vec, u64 vl, u8 seed, u64 *bad_idx,
				   u8 *expected, u8 *actual)
{
	u64 zreg;
	u64 lane;

	for (zreg = 0; zreg < SVE_TEST_ZREGS; zreg++) {
		for (lane = 0; lane < vl; lane++) {
			u64 idx = zreg * vl + lane;
			u8 want = sve_test_expected_byte(zreg, lane, seed);

			if (vec[idx] == want)
				continue;

			*bad_idx = idx;
			*expected = want;
			*actual = vec[idx];
			return -EINVAL;
		}
	}

	return 0;
}

static int sve_test_run_phase(struct sve_test_phase_result *res, u8 seed)
{
	res->seed = seed;
	res->applied_zcr = 0;
	res->vl = 0;
	res->bad_idx = 0;
	res->expected = 0;
	res->actual = 0;
	res->ret = 0;

	memset(res->vec, 0, SVE_TEST_DATA_MAX);
	write_sysreg_s(res->target_zcr, SYS_ZCR_EL1);
	isb();
	res->applied_zcr = read_sysreg_s(SYS_ZCR_EL1);
	res->vl = sve_test_fill(res->vec, seed);
	if (!res->vl || res->vl > SVE_TEST_MAX_VL) {
		res->ret = -EOVERFLOW;
		return res->ret;
	}

	res->ret = sve_test_validate_bytes(res->vec, res->vl, seed, &res->bad_idx,
					   &res->expected, &res->actual);
	return res->ret;
}

static int sve_test_run_once(struct sve_test_thread_ctx *ctx)
{
	unsigned int cpu = ctx->cpu;
	u64 old_zcr;
	u64 default_zcr;
	u64 max_zcr;
	struct sve_test_phase_result *default_res = &ctx->default_res;
	struct sve_test_phase_result *max_res = &ctx->max_res;
	u8 base_seed;
	u8 default_seed;
	u8 max_seed;
	bool max_set_ok = false;
	bool passed = false;
	int final_ret;
	unsigned long seq;

	if (!IS_ENABLED(CONFIG_ARM64_SVE) || !IS_ENABLED(CONFIG_KERNEL_MODE_NEON)) {
		mutex_lock(&sve_test_lock);
		sve_test_out_len = scnprintf(sve_test_out, sve_test_out_max, "%s",
					     cfg_msg);
		mutex_unlock(&sve_test_lock);
		return -EOPNOTSUPP;
	}

	if (!system_supports_sve()) {
		mutex_lock(&sve_test_lock);
		sve_test_out_len = scnprintf(sve_test_out, sve_test_out_max, "%s",
					     cpu_msg);
		mutex_unlock(&sve_test_lock);
		return -EOPNOTSUPP;
	}

	if (!may_use_simd()) {
		mutex_lock(&sve_test_lock);
		sve_test_out_len = scnprintf(sve_test_out, sve_test_out_max,
					     "status=busy\n");
		mutex_unlock(&sve_test_lock);
		return -EAGAIN;
	}
	if (!ctx->default_vec || !ctx->max_vec) {
		mutex_lock(&sve_test_lock);
		sve_test_out_len = scnprintf(sve_test_out, sve_test_out_max,
					     "status=nomem\n");
		mutex_unlock(&sve_test_lock);
		return -ENOMEM;
	}

	mutex_lock(&sve_test_lock);
	base_seed = (u8)sve_test_seed++;
	seq = ++sve_test_seq;
	mutex_unlock(&sve_test_lock);

	default_seed = sve_test_compose_seed(seq, cpu, false);
	max_seed = sve_test_compose_seed(seq, cpu, true);

	default_res->name = "DefaultZcr";
	default_res->is_max_phase = false;
	default_res->vec = ctx->default_vec;
	max_res->name = "MaxZcr";
	max_res->is_max_phase = true;
	max_res->vec = ctx->max_vec;

	kernel_neon_begin();
	old_zcr = read_sysreg_s(SYS_ZCR_EL1);
	default_zcr = old_zcr;
	max_zcr = (old_zcr & ~ZCR_ELx_LEN_MASK) | ZCR_ELx_LEN_MASK;

	default_res->target_zcr = default_zcr;
	sve_test_run_phase(default_res, default_seed);

	max_res->target_zcr = max_zcr;
	sve_test_run_phase(max_res, max_seed);
	max_set_ok = ((max_res->applied_zcr & ZCR_ELx_LEN_MASK) == ZCR_ELx_LEN_MASK);
	passed = !default_res->ret && !max_res->ret;
	final_ret = default_res->ret ? default_res->ret : max_res->ret;

	write_sysreg_s(old_zcr, SYS_ZCR_EL1);
	isb();
	kernel_neon_end();

	mutex_lock(&sve_test_lock);
	if (passed) {
		sve_test_runs++;
	}
	ctx->max_set_ok = max_set_ok;
	ctx->has_result = true;
	ctx->last_run = sve_test_runs;
	ctx->last_seq = seq;
	ctx->last_seed = base_seed;
	sve_test_build_report_locked();
	mutex_unlock(&sve_test_lock);

	if (default_res->ret == -EOVERFLOW) {
		pr_err("sve_test: cpu%u default invalid actual_vl=%llu zcr_el1=%#llx\n",
		       cpu,
		       (unsigned long long)default_res->vl,
		       (unsigned long long)default_res->applied_zcr);
		return default_res->ret;
	}
	if (default_res->ret) {
		pr_err("sve_test: cpu%u default z%llu lane%llu mismatch expected=%02x actual=%02x vl=%llu\n",
		       cpu,
		       (unsigned long long)(default_res->bad_idx / default_res->vl),
		       (unsigned long long)(default_res->bad_idx % default_res->vl),
		       default_res->expected, default_res->actual,
		       (unsigned long long)default_res->vl);
		return default_res->ret;
	}
	if (max_res->ret == -EOVERFLOW) {
		pr_err("sve_test: cpu%u max invalid actual_vl=%llu zcr_el1=%#llx\n",
		       cpu,
		       (unsigned long long)max_res->vl,
		       (unsigned long long)max_res->applied_zcr);
		return max_res->ret;
	}
	if (max_res->ret) {
		pr_err("sve_test: cpu%u max z%llu lane%llu mismatch expected=%02x actual=%02x vl=%llu\n",
		       cpu,
		       (unsigned long long)(max_res->bad_idx / max_res->vl),
		       (unsigned long long)(max_res->bad_idx % max_res->vl),
		       max_res->expected, max_res->actual,
		       (unsigned long long)max_res->vl);
		return max_res->ret;
	}

	return final_ret;
}

static int sve_test_thread(void *arg)
{
	struct sve_test_thread_ctx *ctx = arg;

	while (!kthread_should_stop()) {
		if (READ_ONCE(sve_test_enabled))
			sve_test_run_once(ctx);
		msleep(1);
	}

	return 0;
}

static void sve_test_stop_threads(void)
{
	unsigned int cpu;

	if (!sve_test_threads)
		return;

	for (cpu = 0; cpu < nr_cpu_ids; cpu++) {
		struct task_struct *task = sve_test_threads[cpu].task;

		if (!task)
			continue;

		sve_test_threads[cpu].task = NULL;
		kthread_stop(task);
	}
}

static void sve_test_free_thread_data(void)
{
	unsigned int cpu;

	if (!sve_test_threads)
		return;

	for (cpu = 0; cpu < nr_cpu_ids; cpu++) {
		kfree(sve_test_threads[cpu].default_vec);
		kfree(sve_test_threads[cpu].max_vec);
	}

	kfree(sve_test_threads);
	sve_test_threads = NULL;
	kfree(sve_test_out);
	sve_test_out = NULL;
	sve_test_out_max = 0;
}

static int sve_test_start_locked(void)
{
	unsigned int cpu;
	int ret = 0;

	if (sve_test_enabled)
		return 0;
	if (sve_test_stopping || sve_test_thread_count)
		return -EBUSY;
	if (!sve_test_threads)
		return -ENOMEM;

	pr_info("start sve test\n");

	cpus_read_lock();
	for_each_online_cpu(cpu) {
		struct sve_test_thread_ctx *ctx = &sve_test_threads[cpu];
		struct task_struct *task;

		if (!ctx->default_vec) {
			ctx->default_vec = kmalloc(SVE_TEST_DATA_MAX, GFP_KERNEL);
			if (!ctx->default_vec) {
				ret = -ENOMEM;
				break;
			}
		}

		if (!ctx->max_vec) {
			ctx->max_vec = kmalloc(SVE_TEST_DATA_MAX, GFP_KERNEL);
			if (!ctx->max_vec) {
				ret = -ENOMEM;
				break;
			}
		}

		ctx->cpu = cpu;
		ctx->has_result = false;
		task = kthread_run_on_cpu(sve_test_thread, ctx, cpu, "sve_test/%u");
		if (IS_ERR(task)) {
			ret = PTR_ERR(task);
			break;
		}

		ctx->task = task;
		sve_test_thread_count++;
	}
	cpus_read_unlock();

	if (ret || !sve_test_thread_count) {
		if (!ret)
			ret = -ENODEV;

		sve_test_stopping = true;
		sve_test_set_status_locked("not-running");

		mutex_unlock(&sve_test_lock);
		sve_test_stop_threads();
		mutex_lock(&sve_test_lock);

		sve_test_thread_count = 0;
		sve_test_stopping = false;
		sve_test_set_status_locked("not-running");
		return ret;
	}

	sve_test_enabled = true;
	sve_test_set_status_locked("starting");
	return ret;
}

static void sve_test_stop_locked(void)
{
	if (!sve_test_enabled && !sve_test_thread_count)
		return;

	pr_info("stop sve test\n");

	sve_test_enabled = false;
	sve_test_stopping = true;
	sve_test_set_status_locked("stopped");

	mutex_unlock(&sve_test_lock);
	sve_test_stop_threads();
	mutex_lock(&sve_test_lock);

	sve_test_thread_count = 0;
	sve_test_stopping = false;
	sve_test_set_status_locked("not-running");
}

static ssize_t sve_test_read(struct file *file, char __user *buf,
			     size_t count, loff_t *ppos)
{
	struct sve_test_read_ctx *ctx = file->private_data;
	ssize_t ret;

	if (!ctx)
		return -EINVAL;

	ret = simple_read_from_buffer(buf, count, ppos, ctx->buf, ctx->len);

	return ret;
}

static int sve_test_open(struct inode *inode, struct file *file)
{
	struct sve_test_read_ctx *ctx;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	mutex_lock(&sve_test_lock);
	sve_test_build_report_locked();
	if (sve_test_out_len) {
		ctx->buf = kmemdup_nul(sve_test_out, sve_test_out_len, GFP_KERNEL);
		if (!ctx->buf) {
			mutex_unlock(&sve_test_lock);
			kfree(ctx);
			return -ENOMEM;
		}
		ctx->len = sve_test_out_len;
	}
	mutex_unlock(&sve_test_lock);

	file->private_data = ctx;
	return 0;
}

static int sve_test_release(struct inode *inode, struct file *file)
{
	struct sve_test_read_ctx *ctx = file->private_data;

	kfree(ctx ? ctx->buf : NULL);
	kfree(ctx);
	file->private_data = NULL;
	return 0;
}

static ssize_t sve_test_write(struct file *file, const char __user *buf,
			      size_t count, loff_t *ppos)
{
	char kbuf[8];
	int ret = 0;

	if (!count)
		return 0;

	if (count >= sizeof(kbuf))
		return -EINVAL;

	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;

	kbuf[count] = '\0';

	mutex_lock(&sve_test_lock);
	switch (kbuf[0]) {
	case '1':
		ret = sve_test_start_locked();
		if (ret) {
			mutex_unlock(&sve_test_lock);
			return ret;
		}
		break;
	case '0':
		sve_test_stop_locked();
		break;
	default:
		mutex_unlock(&sve_test_lock);
		return -EINVAL;
	}
	mutex_unlock(&sve_test_lock);

	return count;
}

static const struct file_operations sve_test_fops = {
	.owner = THIS_MODULE,
	.open = sve_test_open,
	.release = sve_test_release,
	.read = sve_test_read,
	.write = sve_test_write,
	.llseek = default_llseek,
};

static struct miscdevice sve_test_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = SVE_TEST_DEV_NAME,
	.fops = &sve_test_fops,
	.mode = 0666,
};

static int __init sve_test_init(void)
{
	int ret;

	sve_test_threads = kcalloc(nr_cpu_ids, sizeof(*sve_test_threads), GFP_KERNEL);
	if (!sve_test_threads)
		return -ENOMEM;

	sve_test_out_max = max_t(size_t, PAGE_SIZE,
				 nr_cpu_ids * SVE_TEST_CPU_OUT_MAX);
	sve_test_out = kzalloc(sve_test_out_max, GFP_KERNEL);
	if (!sve_test_out) {
		sve_test_free_thread_data();
		return -ENOMEM;
	}

	sve_test_init_vm_salt();

	ret = misc_register(&sve_test_miscdev);
	if (ret) {
		sve_test_free_thread_data();
		return ret;
	}

	mutex_lock(&sve_test_lock);
	sve_test_set_status_locked("not-running");
	mutex_unlock(&sve_test_lock);

	pr_info("sve_test: /dev/%s ready, write 1 to start and 0 to stop\n",
		SVE_TEST_DEV_NAME);
	return 0;
}

static void __exit sve_test_exit(void)
{
	mutex_lock(&sve_test_lock);
	sve_test_stop_locked();
	mutex_unlock(&sve_test_lock);

	misc_deregister(&sve_test_miscdev);
	sve_test_free_thread_data();
}

module_init(sve_test_init);
module_exit(sve_test_exit);

MODULE_DESCRIPTION("arm64 SVE sample driver");
MODULE_LICENSE("GPL");
