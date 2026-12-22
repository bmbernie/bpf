//go:build !darwin

package bpf

// DLT_PKTAP identifies Apple packet tap headers. Darwin uses DLT_USER2 (149)
// for live captures, while other platforms use 258.
const DLT_PKTAP DatalinkType = 258
