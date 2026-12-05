OUTPUT_ARCH("riscv")
ENTRY(_start)

SECTIONS
{
  . = 0x80000000;
  .text.init : { *(.text.init) }
  . = ALIGN(0x1000);
  _text_start = .;
  .text : { *(.text .text.*) }
  . = ALIGN(0x1000);
  _text_end = .;

  . = ALIGN(0x1000);
  _noexec_start = .;
  .noexec_code : { *(.noexec_code) }
  . = ALIGN(0x1000);
  _noexec_end = .;

  . = ALIGN(0x1000);
  .tohost : { *(.tohost) }
  . = ALIGN(0x1000);
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) }
  . = ALIGN(0x1000);
  .data : { *(.data .data.* .sdata .sdata.*) }
  . = ALIGN(0x1000);
  .bss : {
    _bss_start = .;
    *(.bss .bss.* .sbss .sbss.* COMMON)
    _bss_end = .;
  }
  . = ALIGN(0x1000);
  _user_stack_bottom = .;
  . += 0x4000;
  _user_stack_top = .;

  . = ALIGN(0x1000);
  _m_stack_bottom = .;
  . += 0x4000;
  _m_stack_top = .;
}
