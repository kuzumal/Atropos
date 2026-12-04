// See LICENSE.Berkeley for license details.
// Fine-grained sub-page segment isolation unit for Rocket-Chip.
//
// Provides `nSegRegs` (default 8) hardware segment registers storing
// [base, length, permission] checked at byte granularity on virtual addresses,
// plus a hardware-walked, swap-in-place protected memory segment table for
// threads whose working set overflows the hardware segment slots.

package freechips.rocketchip.rocket

import chisel3._
import chisel3.util._
import org.chipsalliance.cde.config.Parameters
import freechips.rocketchip.tile.{CoreBundle, CoreModule}
import freechips.rocketchip.util._

object SegCSRs {
  // Supervisor custom R/W CSR space (0x5C0 - 0x5FF)
  val ssegctl        = 0x5C0
  val ssegtbl_base   = 0x5C1
  val ssegtbl_len    = 0x5C2
  val ssegtbl_cap    = 0x5C3
  val sseg_cmd       = 0x5C4
  val sseg_stage_base = 0x5C5
  val sseg_stage_len  = 0x5C6
  val sseg_stage_perm = 0x5C7

  val ssegbase0      = 0x5C8 // 0x5C8..0x5CF (8 slots)
  val sseglen0       = 0x5D0 // 0x5D0..0x5D7 (8 slots)
  val ssegperm0      = 0x5D8 // 0x5D8..0x5DF (8 slots)

  val sseg_stat_hit    = 0x5E0
  val sseg_stat_miss   = 0x5E1
  val sseg_stat_refill = 0x5E2
  val sseg_stat_spill  = 0x5E3
  val sseg_stat_fault  = 0x5E4

  // User custom R/W CSR space (0x800 - 0x8FF)
  // Readable from U-mode; writable from U-mode only when ssegctl.USER_CFG == 1.
  val usegctl        = 0x800
  val useg_cmd       = 0x804
  val useg_stage_base = 0x805
  val useg_stage_len  = 0x806
  val useg_stage_perm = 0x807

  val usegbase0      = 0x808 // 0x808..0x80F (8 slots)
  val useglen0       = 0x810 // 0x810..0x817 (8 slots)
  val usegperm0      = 0x818 // 0x818..0x81F (8 slots)

  // User custom R/O CSR space (0xCC0 - 0xCFF)
  val useg_stat_hit    = 0xCC0
  val useg_stat_miss   = 0xCC1
  val useg_stat_refill = 0xCC2
  val useg_stat_spill  = 0xCC3
  val useg_stat_fault  = 0xCC4

  // Segment permission bit positions
  val PERM_V_BIT = 0
  val PERM_R_BIT = 1
  val PERM_W_BIT = 2
  val PERM_X_BIT = 3
  val PERM_L_BIT = 4 // Locked / pinned in hardware slot (avoid eviction)

  // Control register (ssegctl / usegctl) bit positions
  val CTL_EN_BIT          = 0 // Enforce in U-mode
  val CTL_SUP_EN_BIT      = 1 // Also enforce in S-mode
  val CTL_TBL_EN_BIT      = 2 // Enable protected memory segment table spill & walk
  val CTL_USER_CFG_BIT    = 4 // Allow U-mode direct writes to useg* CSRs
  val CTL_STRICT_LOCK_BIT = 5 // Prevent U-mode from toggling EN once enabled

  // Commands written to sseg_cmd / useg_cmd
  val CMD_NOP         = 0
  val CMD_INSERT      = 1 // Insert staged [base, len, perm]; spill victim to memory table if full
  val CMD_CLEAR_ALL   = 2 // Invalidate all 8 hardware slots & reset tbl_len = 0
  val CMD_FLUSH_FAULT = 3 // Clear fault code & cached walk-miss fault latch

  // Fault codes stored in ssegctl[23:16]
  val FAULT_NONE       = 0
  val FAULT_LOAD_MISS  = 1
  val FAULT_STORE_MISS = 2
  val FAULT_EXEC_MISS  = 3
  val FAULT_LOAD_PERM  = 4
  val FAULT_STORE_PERM = 5
  val FAULT_EXEC_PERM  = 6
  val FAULT_TABLE_FULL = 7

  // Each memory segment table entry is 32 bytes (4 x 64-bit words):
  //   +0x00: base (u64)
  //   +0x08: length (u64)
  //   +0x10: perm (u64: [0]=V, [1]=R, [2]=W, [3]=X, [4]=L)
  //   +0x18: meta (u64: reserved/0)
  val ENTRY_BYTES = 32
  val ENTRY_SHIFT = 5
}

class SegEntry(implicit p: Parameters) extends CoreBundle()(p) {
  val base   = UInt(xLen.W)
  val length = UInt(xLen.W)
  val valid  = Bool()
  val r      = Bool()
  val w      = Bool()
  val x      = Bool()
  val locked = Bool()

  def permAsUInt: UInt = Cat(0.U((xLen - 5).W), locked, x, w, r, valid)

  def setPermFromUInt(v: UInt): Unit = {
    valid  := v(SegCSRs.PERM_V_BIT)
    r      := v(SegCSRs.PERM_R_BIT)
    w      := v(SegCSRs.PERM_W_BIT)
    x      := v(SegCSRs.PERM_X_BIT)
    locked := v(SegCSRs.PERM_L_BIT)
  }

  def reset(): Unit = {
    base   := 0.U
    length := 0.U
    valid  := false.B
    r      := false.B
    w      := false.B
    x      := false.B
    locked := false.B
  }

  /** Overflow-safe, straddle-proof byte-granularity check:
    * returns true iff [addr, addr + accessBytes) is fully contained in [base, base + length).
    */
  def matchesRange(addr: UInt, accessBytes: UInt): Bool = {
    val offset = addr - base
    valid && (addr >= base) && (length >= accessBytes) && (offset <= (length - accessBytes))
  }
}

class SegmentCheckReq(implicit p: Parameters) extends CoreBundle()(p) {
  val valid        = Bool()
  val addr         = UInt(xLen.W)
  val access_bytes = UInt(5.W) // 1, 2, 4, 8, or 16
  val is_read      = Bool()
  val is_write     = Bool()
  val is_exec      = Bool()
  val prv          = UInt(PRV.SZ.W)
}

class SegmentCheckResp extends Bundle {
  val enforced         = Bool() // Segment checking is active for this privilege mode
  val hit              = Bool() // Matched valid hardware slot(s) with required permissions
  val range_hit        = Bool() // Matched at least one valid hardware slot's address range
  val tbl_active       = Bool() // Memory segment table is enabled and non-empty
  val walk_fault_match = Bool() // Matches a completed table walk that found no valid entry
}

class SegmentWalkReq(implicit p: Parameters) extends CoreBundle()(p) {
  val addr         = UInt(xLen.W)
  val access_bytes = UInt(5.W)
  val is_read      = Bool()
  val is_write     = Bool()
  val is_exec      = Bool()
}

/** CSR read/write bridge between CSRFile and SegmentUnit. */
class SegmentCSRIO(implicit p: Parameters) extends CoreBundle()(p) {
  // Readback values
  val ctl         = Output(UInt(xLen.W))
  val user_cfg    = Output(Bool())
  val strict_lock = Output(Bool())
  val tbl_base    = Output(UInt(xLen.W))
  val tbl_len     = Output(UInt(xLen.W))
  val tbl_cap     = Output(UInt(xLen.W))
  val cmd_status  = Output(UInt(xLen.W))
  val stage_base  = Output(UInt(xLen.W))
  val stage_len   = Output(UInt(xLen.W))
  val stage_perm  = Output(UInt(xLen.W))
  val seg_base    = Output(Vec(nSegRegs, UInt(xLen.W)))
  val seg_len     = Output(Vec(nSegRegs, UInt(xLen.W)))
  val seg_perm    = Output(Vec(nSegRegs, UInt(xLen.W)))
  val stat_hit    = Output(UInt(xLen.W))
  val stat_miss   = Output(UInt(xLen.W))
  val stat_refill = Output(UInt(xLen.W))
  val stat_spill  = Output(UInt(xLen.W))
  val stat_fault  = Output(UInt(xLen.W))

  // Write port from CSRFile (in WB stage when csr_wen is asserted)
  val wen         = Input(Bool())
  val waddr       = Input(UInt(CSR.ADDRSZ.W))
  val wdata       = Input(UInt(xLen.W))
  val w_from_user = Input(Bool())
}

class SegmentUnitIO(implicit p: Parameters) extends CoreBundle()(p) {
  val csr       = new SegmentCSRIO
  val if_req    = Input(new SegmentCheckReq)
  val if_resp   = Output(new SegmentCheckResp)
  val mem_req   = Input(new SegmentCheckReq)
  val mem_resp  = Output(new SegmentCheckResp)
  val walk_req  = Flipped(Valid(new SegmentWalkReq))
  val busy      = Output(Bool())

  // Architectural commit signals (from WB stage) for exact stats & fault clearing
  val hit_inc      = Input(UInt(2.W)) // 0, 1, or 2 hits committed in this cycle
  val fault_commit = Input(Valid(UInt(8.W))) // fault code when a segment fault traps in WB

  // Physical D$ port for protected memory segment table reads/writes
  val dmem      = new HellaCacheIO
}

class SegmentUnit(implicit p: Parameters) extends CoreModule()(p) {
  require(xLen == 64, "SegmentUnit currently requires RV64 (xLen == 64)")
  require(nSegRegs == 8, s"SegmentUnit expects 8 hardware segment registers, got $nSegRegs")

  val io = IO(new SegmentUnitIO)

  // ---------------------------------------------------------------------------
  // Architectural state: 8 hardware segment registers + table & control regs
  // ---------------------------------------------------------------------------
  val segs = Reg(Vec(nSegRegs, new SegEntry))

  val ctl_en          = RegInit(false.B)
  val ctl_sup_en      = RegInit(false.B)
  val ctl_tbl_en      = RegInit(false.B)
  val ctl_user_cfg    = RegInit(false.B)
  val ctl_strict_lock = RegInit(false.B)
  val evict_ptr       = RegInit(0.U(log2Ceil(nSegRegs).W))
  val fault_code      = RegInit(0.U(8.W))

  val tbl_base   = RegInit(0.U(xLen.W))
  val tbl_len    = RegInit(0.U(xLen.W))
  val tbl_cap    = RegInit(0.U(xLen.W))
  val stage_base = RegInit(0.U(xLen.W))
  val stage_len  = RegInit(0.U(xLen.W))
  val stage_perm = RegInit(0.U(xLen.W))
  val cmd_status = RegInit(0.U(xLen.W))

  val stat_hit    = RegInit(0.U(xLen.W))
  val stat_miss   = RegInit(0.U(xLen.W))
  val stat_refill = RegInit(0.U(xLen.W))
  val stat_spill  = RegInit(0.U(xLen.W))
  val stat_fault  = RegInit(0.U(xLen.W))

  when (reset.asBool) {
    segs.foreach(_.reset())
  }

  // Cached walk-miss fault latch (prevents infinite replay loop when a walk fails)
  val wf_valid = RegInit(false.B)
  val wf_addr  = RegInit(0.U(xLen.W))
  val wf_r     = RegInit(false.B)
  val wf_w     = RegInit(false.B)
  val wf_x     = RegInit(false.B)

  // ---------------------------------------------------------------------------
  // Combinational victim selection (round-robin from evict_ptr, skipping locked)
  // ---------------------------------------------------------------------------
  def pickVictim(ptr: UInt): (Bool, UInt) = {
    val unpinned = VecInit((0 until nSegRegs).map { off =>
      val idx = (ptr + off.U)(log2Ceil(nSegRegs) - 1, 0)
      !segs(idx).locked
    })
    val hasUnpinned = unpinned.asUInt.orR
    val firstOff    = PriorityEncoder(unpinned.asUInt)
    val victimIdx   = (ptr + firstOff)(log2Ceil(nSegRegs) - 1, 0)
    (hasUnpinned, victimIdx)
  }

  // ---------------------------------------------------------------------------
  // Parallel 1-cycle combinational segment checking (IF and MEM ports)
  // ---------------------------------------------------------------------------
  def checkAccess(req: SegmentCheckReq): SegmentCheckResp = {
    val resp = Wire(new SegmentCheckResp)
    val enforced = ctl_en && (
      (req.prv === PRV.U.U) ||
      (ctl_sup_en && (req.prv === PRV.S.U))
    )
    val rangeHits = segs.map(_.matchesRange(req.addr, req.access_bytes))
    val anyRange  = rangeHits.reduce(_ || _)
    // Order-independent union of permissions across all matching valid hardware slots,
    // ensuring swap-in-place eviction/refill preserves identical access semantics.
    val rOk = (segs zip rangeHits).map { case (s, rh) => rh && s.r }.reduce(_ || _)
    val wOk = (segs zip rangeHits).map { case (s, rh) => rh && s.w }.reduce(_ || _)
    val xOk = (segs zip rangeHits).map { case (s, rh) => rh && s.x }.reduce(_ || _)
    val permOk = (!req.is_read || rOk) && (!req.is_write || wOk) && (!req.is_exec || xOk)

    resp.enforced         := enforced
    resp.range_hit        := anyRange
    resp.hit              := anyRange && permOk
    resp.tbl_active       := ctl_tbl_en && (tbl_len =/= 0.U) && (tbl_base =/= 0.U)
    resp.walk_fault_match := wf_valid &&
      (wf_addr === req.addr) &&
      (wf_r === req.is_read) &&
      (wf_w === req.is_write) &&
      (wf_x === req.is_exec)
    resp
  }

  io.if_resp  := checkAccess(io.if_req)
  io.mem_resp := checkAccess(io.mem_req)

  // ---------------------------------------------------------------------------
  // Physical D$ interface for protected memory segment table spill & walk
  // ---------------------------------------------------------------------------
  val dcIF = Module(new SimpleHellaCacheIF(replayDepth = 2))
  dcIF.io.cache <> io.dmem

  val s_idle :: s_spill_req :: s_spill_wait :: s_walk_req :: s_walk_wait :: s_swap_req :: s_swap_wait :: Nil = Enum(7)
  val state = RegInit(s_idle)

  val busy = state =/= s_idle
  io.busy := busy

  // FSM working registers
  val word_idx     = RegInit(0.U(2.W)) // 0=base, 1=length, 2=perm, 3=meta
  val tbl_idx      = RegInit(0.U(xLen.W))
  val victim_slot  = RegInit(0.U(log2Ceil(nSegRegs).W))
  val spill_entry  = Reg(new SegEntry)
  val insert_entry = Reg(new SegEntry)

  val walk_addr    = RegInit(0.U(xLen.W))
  val walk_bytes   = RegInit(0.U(5.W))
  val walk_r       = RegInit(false.B)
  val walk_w       = RegInit(false.B)
  val walk_x       = RegInit(false.B)
  val walk_base    = RegInit(0.U(xLen.W))
  val walk_len     = RegInit(0.U(xLen.W))

  val is_write_state = (state === s_spill_req) || (state === s_swap_req)
  val is_read_state  = state === s_walk_req
  val issue_valid    = is_write_state || is_read_state

  val mem_addr = (tbl_base + (tbl_idx << SegCSRs.ENTRY_SHIFT).asUInt + (word_idx << 3).asUInt)(paddrBits - 1, 0)
  val write_word_data = MuxLookup(word_idx, 0.U(xLen.W))(Seq(
    0.U -> spill_entry.base,
    1.U -> spill_entry.length,
    2.U -> spill_entry.permAsUInt,
    3.U -> 0.U(xLen.W)
  ))

  dcIF.io.requestor.req.valid := issue_valid
  dcIF.io.requestor.req.bits.addr := mem_addr
  dcIF.io.requestor.req.bits.tag := word_idx
  dcIF.io.requestor.req.bits.cmd := Mux(is_write_state, M_XWR, M_XRD)
  dcIF.io.requestor.req.bits.size := 3.U // 8-byte doubleword
  dcIF.io.requestor.req.bits.signed := false.B
  dcIF.io.requestor.req.bits.dprv := PRV.M.U // Protected physical access
  dcIF.io.requestor.req.bits.dv := false.B
  dcIF.io.requestor.req.bits.data := Fill(coreDataBits / xLen, write_word_data)
  dcIF.io.requestor.req.bits.phys := true.B
  dcIF.io.requestor.req.bits.no_resp := false.B
  dcIF.io.requestor.req.bits.no_alloc := false.B
  dcIF.io.requestor.req.bits.no_xcpt := true.B
  dcIF.io.requestor.req.bits.mask := 0xFF.U(coreDataBytes.W)
  dcIF.io.requestor.req.bits.idx.foreach(_ := mem_addr)
  dcIF.io.requestor.s1_kill := false.B
  dcIF.io.requestor.s2_kill := false.B
  dcIF.io.requestor.s1_data.data := Fill(coreDataBits / xLen, write_word_data)
  dcIF.io.requestor.s1_data.mask := 0xFF.U(coreDataBytes.W)
  dcIF.io.requestor.keep_clock_enabled := busy || io.walk_req.valid
  dcIF.io.requestor.dcache_print_enable := false.B
  dcIF.io.requestor.dcache_monitor.valid := false.B
  dcIF.io.requestor.dcache_monitor.bits := 0.U.asTypeOf(dcIF.io.requestor.dcache_monitor.bits)
  dcIF.io.requestor.uncached_resp.foreach(_.ready := true.B)

  // Override top-level control signals that SimpleHellaCacheIF leaves DontCare
  io.dmem.keep_clock_enabled := busy || io.walk_req.valid
  io.dmem.dcache_print_enable := false.B
  io.dmem.dcache_monitor.valid := false.B
  io.dmem.dcache_monitor.bits := 0.U.asTypeOf(io.dmem.dcache_monitor.bits)

  // ---------------------------------------------------------------------------
  // Architectural counter & fault updates from WB
  // ---------------------------------------------------------------------------
  when (io.hit_inc =/= 0.U) {
    stat_hit := stat_hit + io.hit_inc
  }
  when (io.fault_commit.valid) {
    stat_fault := stat_fault + 1.U
    fault_code := io.fault_commit.bits
    wf_valid   := false.B
  }

  // ---------------------------------------------------------------------------
  // CSR readback wiring
  // ---------------------------------------------------------------------------
  io.csr.ctl := Cat(
    0.U((xLen - 24).W),
    fault_code,
    0.U((8 - log2Ceil(nSegRegs)).W),
    evict_ptr,
    0.U(2.W),
    ctl_strict_lock,
    ctl_user_cfg,
    false.B,
    ctl_tbl_en,
    ctl_sup_en,
    ctl_en
  )
  io.csr.user_cfg    := ctl_user_cfg
  io.csr.strict_lock := ctl_strict_lock
  io.csr.tbl_base    := tbl_base
  io.csr.tbl_len     := tbl_len
  io.csr.tbl_cap     := tbl_cap
  io.csr.cmd_status  := cmd_status
  io.csr.stage_base  := stage_base
  io.csr.stage_len   := stage_len
  io.csr.stage_perm  := stage_perm
  for (i <- 0 until nSegRegs) {
    io.csr.seg_base(i) := segs(i).base
    io.csr.seg_len(i)  := segs(i).length
    io.csr.seg_perm(i) := segs(i).permAsUInt
  }
  io.csr.stat_hit    := stat_hit
  io.csr.stat_miss   := stat_miss
  io.csr.stat_refill := stat_refill
  io.csr.stat_spill  := stat_spill
  io.csr.stat_fault  := stat_fault

  // ---------------------------------------------------------------------------
  // CSR write handling (executed on WB commit when state === s_idle)
  // ---------------------------------------------------------------------------
  val csr_cmd_insert = WireDefault(false.B)

  when (io.csr.wen) {
    val a = io.csr.waddr
    val d = io.csr.wdata
    val fromUser = io.csr.w_from_user

    // Any configuration change invalidates any cached walk-miss fault latch
    wf_valid := false.B

    when (a === SegCSRs.ssegctl.U && !fromUser) {
      ctl_en          := d(SegCSRs.CTL_EN_BIT)
      ctl_sup_en      := d(SegCSRs.CTL_SUP_EN_BIT)
      ctl_tbl_en      := d(SegCSRs.CTL_TBL_EN_BIT)
      ctl_user_cfg    := d(SegCSRs.CTL_USER_CFG_BIT)
      ctl_strict_lock := d(SegCSRs.CTL_STRICT_LOCK_BIT)
      evict_ptr       := d(8 + log2Ceil(nSegRegs) - 1, 8)
      fault_code      := d(23, 16)
    }.elsewhen (a === SegCSRs.usegctl.U) {
      when (!fromUser || (ctl_user_cfg && !ctl_strict_lock)) {
        ctl_en    := d(SegCSRs.CTL_EN_BIT)
        evict_ptr := d(8 + log2Ceil(nSegRegs) - 1, 8)
      }
    }.elsewhen (a === SegCSRs.ssegtbl_base.U && !fromUser) {
      // Enforce 32-byte alignment for table base physical address
      tbl_base := Cat(d(xLen - 1, SegCSRs.ENTRY_SHIFT), 0.U(SegCSRs.ENTRY_SHIFT.W))
    }.elsewhen (a === SegCSRs.ssegtbl_len.U && !fromUser) {
      tbl_len := d
    }.elsewhen (a === SegCSRs.ssegtbl_cap.U && !fromUser) {
      tbl_cap := d
    }.elsewhen (a === SegCSRs.sseg_stage_base.U || a === SegCSRs.useg_stage_base.U) {
      stage_base := d
    }.elsewhen (a === SegCSRs.sseg_stage_len.U || a === SegCSRs.useg_stage_len.U) {
      stage_len := d
    }.elsewhen (a === SegCSRs.sseg_stage_perm.U || a === SegCSRs.useg_stage_perm.U) {
      stage_perm := d & 0x1F.U
    }.elsewhen (a === SegCSRs.sseg_cmd.U || a === SegCSRs.useg_cmd.U) {
      when (d === SegCSRs.CMD_INSERT.U) {
        csr_cmd_insert := true.B
      }.elsewhen (d === SegCSRs.CMD_CLEAR_ALL.U) {
        segs.foreach(_.reset())
        tbl_len    := 0.U
        evict_ptr  := 0.U
        fault_code := 0.U
        cmd_status := 0.U
      }.elsewhen (d === SegCSRs.CMD_FLUSH_FAULT.U) {
        fault_code := 0.U
        cmd_status := 0.U
        wf_valid   := false.B
      }
    }.elsewhen (a === SegCSRs.sseg_stat_hit.U && !fromUser) {
      stat_hit := d
    }.elsewhen (a === SegCSRs.sseg_stat_miss.U && !fromUser) {
      stat_miss := d
    }.elsewhen (a === SegCSRs.sseg_stat_refill.U && !fromUser) {
      stat_refill := d
    }.elsewhen (a === SegCSRs.sseg_stat_spill.U && !fromUser) {
      stat_spill := d
    }.elsewhen (a === SegCSRs.sseg_stat_fault.U && !fromUser) {
      stat_fault := d
    }

    for (i <- 0 until nSegRegs) {
      when (a === (SegCSRs.ssegbase0 + i).U || a === (SegCSRs.usegbase0 + i).U) {
        segs(i).base := d
      }
      when (a === (SegCSRs.sseglen0 + i).U || a === (SegCSRs.useglen0 + i).U) {
        segs(i).length := d
      }
      when (a === (SegCSRs.ssegperm0 + i).U || a === (SegCSRs.usegperm0 + i).U) {
        segs(i).setPermFromUInt(d)
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Hardware Spill & Memory Segment Table Walk FSM
  // ---------------------------------------------------------------------------
  switch (state) {
    is (s_idle) {
      when (csr_cmd_insert) {
        val freeMask = VecInit(segs.map(!_.valid)).asUInt
        val hasFree  = freeMask.orR
        val freeIdx  = PriorityEncoder(freeMask)

        val staged = Wire(new SegEntry)
        staged.base   := stage_base
        staged.length := stage_len
        staged.setPermFromUInt(stage_perm)

        when (hasFree) {
          // Fast path: free hardware slot available, install in 1 cycle
          segs(freeIdx) := staged
          cmd_status    := 0.U
        }.otherwise {
          // Hardware slots full: spill an unpinned victim to memory segment table
          val (hasUnpinned, victim) = pickVictim(evict_ptr)
          val canSpill = hasUnpinned && ctl_tbl_en && (tbl_base =/= 0.U) && (tbl_len < tbl_cap)
          when (canSpill) {
            victim_slot  := victim
            spill_entry  := segs(victim)
            insert_entry := staged
            tbl_idx      := tbl_len
            word_idx     := 0.U
            evict_ptr    := (victim + 1.U)(log2Ceil(nSegRegs) - 1, 0)
            cmd_status   := 0.U
            state        := s_spill_req
          }.otherwise {
            fault_code := SegCSRs.FAULT_TABLE_FULL.U
            cmd_status := SegCSRs.FAULT_TABLE_FULL.U
          }
        }
      }.elsewhen (io.walk_req.valid) {
        // Hardware segment miss with active memory segment table: start table walk
        walk_addr  := io.walk_req.bits.addr
        walk_bytes := io.walk_req.bits.access_bytes
        walk_r     := io.walk_req.bits.is_read
        walk_w     := io.walk_req.bits.is_write
        walk_x     := io.walk_req.bits.is_exec
        tbl_idx    := 0.U
        word_idx   := 0.U
        stat_miss  := stat_miss + 1.U
        state      := s_walk_req
      }
    }

    // Spill evicted hardware slot to memory segment table on CMD_INSERT overflow
    is (s_spill_req) {
      when (dcIF.io.requestor.req.fire) {
        state := s_spill_wait
      }
    }
    is (s_spill_wait) {
      when (dcIF.io.requestor.resp.valid) {
        when (word_idx === 3.U) {
          segs(victim_slot) := insert_entry
          tbl_len           := tbl_len + 1.U
          stat_spill        := stat_spill + 1.U
          state             := s_idle
        }.otherwise {
          word_idx := word_idx + 1.U
          state    := s_spill_req
        }
      }
    }

    // Walk memory segment table entries 0 .. tbl_len - 1
    is (s_walk_req) {
      when (dcIF.io.requestor.req.fire) {
        state := s_walk_wait
      }
    }
    is (s_walk_wait) {
      when (dcIF.io.requestor.resp.valid) {
        val rdata = dcIF.io.requestor.resp.bits.data(xLen - 1, 0)
        when (word_idx === 0.U) {
          walk_base := rdata
          word_idx  := 1.U
          state     := s_walk_req
        }.elsewhen (word_idx === 1.U) {
          walk_len := rdata
          word_idx := 2.U
          state    := s_walk_req
        }.otherwise {
          // word_idx === 2: perm word received; evaluate entry
          val cand = Wire(new SegEntry)
          cand.base   := walk_base
          cand.length := walk_len
          cand.setPermFromUInt(rdata)

          val rangeOk = cand.matchesRange(walk_addr, walk_bytes)
          val permOk  = (!walk_r || cand.r) && (!walk_w || cand.w) && (!walk_x || cand.x)

          when (rangeOk && permOk) {
            // Found matching entry in memory table! Refill into HW slot via swap-in-place.
            val freeMask = VecInit(segs.map(!_.valid)).asUInt
            val hasFree  = freeMask.orR
            val freeIdx  = PriorityEncoder(freeMask)
            val (hasUnpinned, victim) = pickVictim(evict_ptr)

            when (hasFree) {
              // Rare case: free HW slot exists while table is non-empty -> clear memory slot (swap with invalid)
              victim_slot := freeIdx
              spill_entry.reset()
              insert_entry := cand
              word_idx     := 0.U
              state        := s_swap_req
            }.elsewhen (hasUnpinned) {
              victim_slot  := victim
              spill_entry  := segs(victim)
              insert_entry := cand
              evict_ptr    := (victim + 1.U)(log2Ceil(nSegRegs) - 1, 0)
              word_idx     := 0.U
              state        := s_swap_req
            }.otherwise {
              // All 8 HW slots are locked/pinned: cannot refill
              wf_valid   := true.B
              wf_addr    := walk_addr
              wf_r       := walk_r
              wf_w       := walk_w
              wf_x       := walk_x
              fault_code := SegCSRs.FAULT_TABLE_FULL.U
              state      := s_idle
            }
          }.otherwise {
            // Entry did not match; advance to next entry or finish with walk fault
            when ((tbl_idx + 1.U) < tbl_len) {
              tbl_idx  := tbl_idx + 1.U
              word_idx := 0.U
              state    := s_walk_req
            }.otherwise {
              wf_valid := true.B
              wf_addr  := walk_addr
              wf_r     := walk_r
              wf_w     := walk_w
              wf_x     := walk_x
              state    := s_idle
            }
          }
        }
      }
    }

    // Swap-in-place: write evicted HW slot into the memory table slot just refilled
    is (s_swap_req) {
      when (dcIF.io.requestor.req.fire) {
        state := s_swap_wait
      }
    }
    is (s_swap_wait) {
      when (dcIF.io.requestor.resp.valid) {
        when (word_idx === 3.U) {
          segs(victim_slot) := insert_entry
          stat_refill       := stat_refill + 1.U
          when (spill_entry.valid) {
            stat_spill := stat_spill + 1.U
          }
          state := s_idle
        }.otherwise {
          word_idx := word_idx + 1.U
          state    := s_swap_req
        }
      }
    }
  }
}
