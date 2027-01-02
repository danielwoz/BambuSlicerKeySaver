#pragma once
#include <string>
#include "bigint.h"
#include "reconstruct.h"

// ===========================================================================
// I/O helpers
// ===========================================================================
std::string slurp(const std::string& path);

bool write_pem_output(const std::string& path,
                      const DRecon& R, const bn::BigInt& N);

// Write a recovered key file. If `path` already holds different content, the
// old file is kept beside it as "<stem>.<YYYYMMDD><ext>" (with "-2", "-3"... on
// same-day collisions) before the new key replaces it.
bool write_key_output(const std::string& path, const std::string& data);
