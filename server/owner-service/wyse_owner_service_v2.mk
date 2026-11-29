.PHONY: owner-service-v2
owner-service-v2:
	$(CXX) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES) $(mock_device_CPPFLAGS) $(CPPFLAGS) $(AM_CXXFLAGS) $(CXXFLAGS) -c $(CHECK_DIR)/wyse_owner_service_v2.cpp -o $(CHECK_DIR)/wyse_owner_service_v2.o
	$(CXX) $(LDFLAGS) -o $(CHECK_DIR)/owner-service-v2 $(CHECK_DIR)/wyse_owner_service_v2.o mock_device-MockTunnelServer.o mock_device-MockPairingServer.o mock_device-GuardEnrollment.o $(mock_device_LDADD) $(LIBS)
