# simplelink-example-builder

**[Build summary page Click HERE to see the page](https://muxedup.github.io/simplelink-example-builder/)**: memory usage of every board and example in the latest build. Earlier builds are listed under *All builds*.

> [!NOTE]
> This project is not affiliated with Texas Instruments. This only exists to generate code size reports for TI Simplelink SDK BLE examples. Please use the [E2E forums](https://e2e.ti.com) for any product support. Information here is for reference only and comes with no warranty implicit or otherwise.

CI that builds [TI's SimpleLink ble5stack examples](https://github.com/TexasInstruments/simplelink-ble5stack-examples)
with GitHub Actions and publishes a memory usage report for every example, board, compiler and RTOS that is available in the example repository.

If you ever wanted to know how much flash and SRAM a particular example uses, well now you can know without downloading and building the example yourself.

The SDKs come from TI's public repos, with the commit pinned in the example repository submodules:

| Submodule path | Source |
|---|---|
| `cc13xx_cc26xx_sdk` | https://github.com/TexasInstruments/simplelink-lowpower-f2-sdk |
| `simplelink-lowpower-f3-sdk` | https://github.com/TexasInstruments/simplelink-lowpower-f3-sdk |


## BLE heap per connection

For LPF2 (`cc13xx_cc26xx_sdk`) projects, each example page also shows a **BLE heap** card and the all-examples table has a **Heap / conn** column. They come from `.github/scripts/conn_heap_estimate.py`. For each project it runs SysConfig and compiles a small probe with `tiarmclang` to read the exact sizes of the per-connection stack structures for that build. It then applies a heap model calibrated on hardware: the ICall heap was measured with `ICall_getHeapStats()` on CC26X2R1, CC1352P-2, CC2652R7 and CC1354P10 (`host_test`). Those measurements are in `.github/data/hil_heap_baseline.json` and are shown alongside the estimate where they exist.

The card also breaks down **what else is on the heap at start-up**. On the four HIL boards each example was run for a few seconds, paused over JTAG, and its SRAM dumped. Every heap block is then named by the variable or task that points at it, and grouped: connection-slot tables, task stacks (the BLE stack task's 4 KB stack lives on this heap), BLE controller and host tables, RTOS/POSIX objects, drivers and the application. Other boards with the same device family reuse those numbers and are marked as extrapolated. The data is in `.github/data/hil_heap_census.json`.

Most of a connection's cost (about 800 B) is reserved at start-up for every `MAX_NUM_BLE_CONNS` slot, whether a link is open or not. Application allocations per link are read from source and are not yet validated on hardware.

Run it locally against a checkout of TI's examples:

```sh
TICLANG_ARMCOMPILER=~/ti/ti-cgt-armllvm_<ver> SYSCONFIG_TOOL=~/ti/sysconfig_<ver>/sysconfig_cli.sh \
  python3 .github/scripts/conn_heap_estimate.py ti/examples/rtos/CC26X2R1_LAUNCHXL -v
```
