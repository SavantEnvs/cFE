# Mission config for the fuzz build: one native CPU, no apps (the fuzz harnesses start their own
# in-process app). Everything else comes from the cFS bundle's sample_defs (see mayhem/build.sh).
SET(MISSION_NAME "FuzzMission")
SET(SPACECRAFT_ID 0x42)
SET(MISSION_CPUNAMES cpu1)
SET(cpu1_PROCESSORID 1)
SET(cpu1_APPLIST)
