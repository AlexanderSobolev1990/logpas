#pragma once
#include "service.hpp"

Response session_request(Request& request, bool start = true);
int run_session_agent(int ready_fd);
