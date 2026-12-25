# Bugs in the PROM firmware

These are possible bugs in SGI's firmware (version 4.18), found by reading the decompiled code. The decompiler reproduces the firmware exactly, so they are also in the rebuilt image.

## The SCSI driver requeues an aborted command with the wrong address

- **Function:** `aic7880_queue_abort` (`0x8101d870`)
- **Status:** found by reading the code, not tested on hardware
- **Impact:** probably none in the PROM, since nothing seems to call this code

The sequencer program of the AIC-7880 reads each SCB from memory by DMA. It gets the address from a table that the driver fills in, indexed by the SCB's number.

The SCB that the sequencer expects is at offset `0xc` of the driver's structure. When the driver starts a command, `Ph_OptimaEnque` adds that offset, and sets bit 30 of the address:

```c
table[n] = ((scb + 0xc) & PHYS_ADDR_MASK) | 0x40000000;
```

To abort a command that the sequencer has already started, `Ph_OptimaAbortActive` changes the SCB and usually calls `aic7880_queue_abort` to queue it again. That function replaces the address in the table, but does neither:

```c
table[n] = scb & PHYS_ADDR_MASK;
```

The sequencer would then read its SCB from the start of the driver's structure, so the target, the control flags, and the message to send would all be wrong. Bit 30 also matters: according to a comment in Linux's `arch/mips/sgi-ip32/ip32-dma.c`, PCI devices see memory at 0, or at `0x40000000` for native-endian accesses. Without it, the bytes of each word would probably be in the wrong order.

`aic7880_queue_abort` flushes the cache for `scb + 0xc`, which suggests that the missing offset is a mistake. `OptimaRequestSense` also queues an SCB again, but it leaves the address in the table alone, so it isn't affected.

The only path to this code is from `adp78_abort_scb` (`0x81024eac`), by way of `Ph_OptimaAbortActive`. There are no calls to `adp78_abort_scb` in the firmware, and its address isn't in any table. When a command times out, `adp78_poll_completion` returns an error without aborting it.

**Possible fix:** store the same address as `Ph_OptimaEnque`, or don't change the table, since it should still have the right address.
