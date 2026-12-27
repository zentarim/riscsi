# fio uses the stock libiscsi engine

fio stays the initiator. The load-test package builds upstream fio with its libiscsi engine unmodified. That engine sends READ CAPACITY (16) and READ (16) or WRITE (16). riscsi implements those commands, and a baseline load test completed on that engine, so the build does not patch the engine to send the (10) CDBs.
