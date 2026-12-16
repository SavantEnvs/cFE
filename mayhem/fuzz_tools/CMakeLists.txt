# Mission "tools" dir for the fuzz build: only the table tool cFE's mission build requires
# (the bundle's tools/CMakeLists.txt also builds tblCRCTool and commandline-tools, unused here).
project(CFETOOLS C)
add_subdirectory(elf2cfetbl)
