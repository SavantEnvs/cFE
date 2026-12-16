# The cFS sample's flags, minus -Werror and the gcc-only -Wno-stringop-* options (built with clang).
add_compile_options(-std=c99 -Wall)
add_definitions(-D_XOPEN_SOURCE=600)
