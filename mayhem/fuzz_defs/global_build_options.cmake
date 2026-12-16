# Same as the cFS sample, minus -Werror (clang + sanitizers warn differently from gcc).
set(MISSION_RESOURCEID_MODE "SIMPLE")
include_directories(${MISSION_DEFS}/inc)
add_compile_options(-std=c99 -Wall -fno-common)
