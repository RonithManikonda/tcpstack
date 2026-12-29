#include "tcpstack/seq_num.hpp"

#include <ostream>

namespace tcpstack {

std::string to_string(SeqNum s) { return std::to_string(s.value()); }

std::ostream& operator<<(std::ostream& os, SeqNum s) { return os << to_string(s); }

}  // namespace tcpstack
