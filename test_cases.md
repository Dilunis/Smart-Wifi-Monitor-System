5.1.	Testing Methodology

The software proxy gateway was tested using a local computer acting as the gateway host and multiple client devices (smartphones and laptops) connected via LAN. All HTTP traffic from client devices was routed through proxy_server.py on port 8888 to evaluate dynamic socket throttling, live quota tracking in SQLite, unknown device detection, and HTTP 403 access blocking.
5.2	.Test Cases
Table 5.1: Test Cases
# Test Cases – Smart WiFi Monitoring and Simulated Load Balancer

| Test Case ID | Feature / Module | Test Condition / Input | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Admin Authentication | Submit valid/invalid JWT admin login credentials on the React UI | Grants token access for valid logins; blocks unauthorized actions | JWT issued and validated successfully | PASS |
| **TC-02** | Unauthorized Device Detection | Connect an unknown client IP/MAC address to the network | Triggers red-warning badge and single-click block control zone | Unknown IP highlighted red on React UI | PASS |
| **TC-03** | Dynamic Socket Throttling | Set device priority to "Low" or "Medium" on the dashboard | Injects artificial socket delay (`time.sleep()`) on port 8888 dynamically based on priority weight | Traffic slowed down | PASS |
| **TC-04** | Quota Enforcement | Transfer data until client byte usage reaches/equals `allocated_quota_mb` (100%) | Intercepts HTTP requests and returns HTTP 403 Forbidden page | Internet access blocked with 403 status page | PASS |
| **TC-05** | Single-Click Device Blocking | Admin clicks "Block" button for a specific device IP | Updates database rules and terminates active proxy client connections | Device blocked instantly without reloading UI | PASS |
