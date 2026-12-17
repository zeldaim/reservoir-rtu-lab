# CI 용 (cocotb + Icarus Verilog). 로컬 PC 에서는 실행하지 못했다. 인터락 시험은 test_hw.py(Yosys 넷리스트)가 한다.
SIM ?= icarus
TOPLEVEL_LANG = verilog
VERILOG_SOURCES = $(PWD)/can_ids_hw.v
TOPLEVEL = can_ids_hw
MODULE = test_cocotb
include $(shell cocotb-config --makefiles)/Makefile.sim
