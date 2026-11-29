.PHONY: test-sim-guard
test-sim-guard:
	$(CXX) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES) $(mock_device_CPPFLAGS) $(CPPFLAGS) $(AM_CXXFLAGS) $(CXXFLAGS) -c $(CHECK_DIR)/test_simulated_guard_enrollment.cpp -o $(CHECK_DIR)/test_simulated_guard_enrollment.o
	$(CXX) $(LDFLAGS) -o $(CHECK_DIR)/test-sim-guard $(CHECK_DIR)/test_simulated_guard_enrollment.o mock_device-MockDDServer.o libWeaveTestCommon.a $(COMMON_LDADD) $(LIBS)
