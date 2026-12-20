#pragma once

#include "executable_names_text.h"
#include "install_root_files_text.h"

namespace cerffrontend {

inline constexpr char kGlobalConfigFileName[] = CERF_GLOBAL_CONFIG_NAME;
inline constexpr char kGlobalDefaultsFileName[] = CERF_GLOBAL_DEFAULTS_NAME;
inline constexpr char kNoticesFileName[]      = CERF_NOTICES_NAME;
inline constexpr char kInstalledFilesName[]   = CERF_INSTALLED_FILES_NAME;
inline constexpr char kInstalledFilesKey[]    = CERF_INSTALLED_FILES_KEY;
inline constexpr char kScreenshotsDirName[]   = "screenshots";
inline constexpr char kShadersDirName[]       = CERF_SHADERS_DIR_NAME;
inline constexpr char kManagerLogFileName[]   = "manager.log";
inline constexpr char kUninstallerFileName[]  = CERF_UNINSTALLER_NAME ".exe";
inline constexpr char kOldCfImageName[]       = "CF.IMG";
inline constexpr char kOldSdImageName[]       = "SD.IMG";

}
