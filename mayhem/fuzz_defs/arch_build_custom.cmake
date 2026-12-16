# Extra compile/link flags for every cFE/OSAL/PSP object, taken from the environment at configure
# time: mayhem/build.sh sets CFE_EXTRA_FLAGS to the sanitizer + coverage + DWARF-3 flags for the
# fuzz tree and to the plain flags for the unit-test tree.
set(CFE_EXTRA_FLAGS "$ENV{CFE_EXTRA_FLAGS}")
separate_arguments(CFE_EXTRA_FLAGS_LIST UNIX_COMMAND "${CFE_EXTRA_FLAGS}")
add_compile_options(${CFE_EXTRA_FLAGS_LIST})
add_link_options(${CFE_EXTRA_FLAGS_LIST})
# UBSan's -fsanitize=null fires on every boot in the ES library: cfe_es_mempool.c's ALIGN_OF()
# is the classic offsetof-through-a-null-pointer idiom (constant-folded, no real access). Turn
# that one check off for the es target only when sanitizing; real null dereferences still SEGV.
if (CFE_EXTRA_FLAGS MATCHES "fsanitize=[^ ]*undefined")
  add_compile_options($<$<STREQUAL:$<TARGET_PROPERTY:NAME>,es>:-fno-sanitize=null>)
endif()
