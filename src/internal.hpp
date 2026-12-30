#pragma once
// Internal umbrella header for the age wire-format module and tests. The
// implementation is split into:
//   secret.hpp            byte views, move-only cleansed Secret, common checks
//   crypto/provider.hpp   immutable crypto suite descriptors + OpenSSL provider
//   encoding.hpp          canonical Base64 and Bech32 codecs
//   recipient.hpp         immutable age wrap-suite descriptors + recipient logic
#include "secret.hpp"
#include "crypto/provider.hpp"
#include "encoding.hpp"
