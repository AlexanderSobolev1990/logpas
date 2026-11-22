#pragma once
#include "service.hpp"

Response session_request(Request& request, bool start = true, bool preserve_password = false);
int run_session_agent(int ready_fd);
