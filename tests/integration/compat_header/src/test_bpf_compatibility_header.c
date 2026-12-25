// SPDX-License-Identifier: BSD-3.0-Clause

// Match the forward declaration in libbpf.h.
struct bpf_insn;

#ifndef CAPSTONE_BPF_USE_CS_PREFIX
#define CAPSTONE_BPF_USE_CS_PREFIX
#endif
#include <capstone/capstone.h>

int bpf(void)
{
	cs_bpf_insn id = BPF_INS_ADD;
	enum cs_bpf_insn *tag = &id;
	return *tag == BPF_INS_ADD ? 0 : -1;
}
