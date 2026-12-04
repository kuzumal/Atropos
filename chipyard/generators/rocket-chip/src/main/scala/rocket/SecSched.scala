// See LICENSE.Berkeley for license details.
// AtroposV2 Temporal Security Scheduling Unit (SecSchedUnit) for Rocket-Chip.
//
// Expresses four security semantics as temporal thread-scheduling constraints:
//   1. Move Semantic (LLC-backed Move Table + per-core MoveCache invalidated via
//      existing TileLink dcache_probe / dcache_self_evict + spilled-segment scan)
//   2. Reentry Control (LLC-backed Reentry Table + per-core ReentryCache tracking
//      occupied (entry_id, owner_tid) across preemptions + optional cooldown window)
//   3. Spectre Mitigation (explicit `btb.flush` instruction + domain-batched
//      hardware scheduling in ThreadManager with anti-starvation batch_limit)
//   4. Non-Return Call Mitigation (S-mode-protected cross-boundary cycle-budget
//      watchdog supporting both direct ThreadManager preemption and precise S-mode trap)

package freechips.rocketchip.rocket

import chisel3._
import chisel3.util._
import org.chipsalliance.cde.config.Parameters
import freechips.rocketchip.tile.{CoreBundle, CoreModule}

object SecCSRs {
  // Supervisor custom R/W CSRs (0x5E8..0x5F9)
  val ssec_ctl              = 0x5E8
  val ssec_cmd              = 0x5E9
  val ssec_arg0             = 0x5EA
  val ssec_arg1             = 0x5EB
  val ssec_arg2             = 0x5EC
  val ssec_tbl_base         = 0x5ED
  val ssec_cur_domain       = 0x5EE
  val ssec_reentry_cooldown = 0x5EF
  val ssec_xcall_budget     = 0x5F0
  val ssec_batch_limit      = 0x5F1

  // Hardware performance counters (Supervisor R/W)
  val ssec_stat_move_ok       = 0x5F2
  val ssec_stat_move_conflict = 0x5F3
  val ssec_stat_reentry_ok    = 0x5F4
  val ssec_stat_reentry_block = 0x5F5
  val ssec_stat_btb_flush     = 0x5F6
  val ssec_stat_nonret_preempt= 0x5F7
  val ssec_stat_cache_hit     = 0x5F8
  val ssec_stat_cache_refill  = 0x5F9

  // User custom CSRs (0x821..0x826; writes require ssec_ctl.USER_CFG == 1,
  // and U-mode can NEVER arm/disarm xcall watchdog or modify ssec_ctl)
  val usec_cmd          = 0x821
  val usec_arg0         = 0x822
  val usec_arg1         = 0x823
  val usec_arg2         = 0x824
  val usec_cur_domain   = 0x825
  val usec_xcall_budget = 0x826

  // User custom R/O performance counters (0xCC8..0xCCF)
  val usec_stat_move_ok        = 0xCC8
  val usec_stat_move_conflict  = 0xCC9
  val usec_stat_reentry_ok     = 0xCCA
  val usec_stat_reentry_block  = 0xCCB
  val usec_stat_btb_flush      = 0xCCC
  val usec_stat_nonret_preempt = 0xCCD
  val usec_stat_cache_hit      = 0xCCE
  val usec_stat_cache_refill   = 0xCCF

  // Control register bit positions (ssec_ctl)
  val CTL_MOVE_EN_BIT       = 0
  val CTL_REENTRY_EN_BIT    = 1
  val CTL_BATCH_EN_BIT      = 2 // Domain-batched scheduling in ThreadManager
  val CTL_NONRET_EN_BIT     = 3 // Cross-boundary cycle-budget watchdog
  val CTL_NONRET_TM_BIT     = 4 // 0=precise preemption trap, 1=direct ThreadManager preempt
  val CTL_TBL_EN_BIT        = 5 // Enable LLC-backed coherent physical Move/Reentry table
  val CTL_USER_CFG_BIT      = 6 // Allow U-mode usec_* commands (except xcall)
  val CTL_NONRET_SUP_EN_BIT = 7 // Also count xcall budget in S-mode (for bare-metal tests)

  // Commands written to ssec_cmd / usec_cmd
  val CMD_NOP           = 0
  val CMD_MOVE_CHECK    = 1  // Check [arg0=base, arg1=len, arg2=tid] vs MoveCache (+ spilled segs if arg0==0)
  val CMD_MOVE_REGISTER = 2  // Register [arg0=base, arg1=len, arg2=owner_tid] into MoveCache (+ LLC table)
  val CMD_MOVE_RELEASE  = 3  // Release entry matching [arg0=base, arg1=len] from MoveCache (+ LLC table)
  val CMD_MOVE_CLEAR    = 4  // Clear all MoveCache entries (+ LLC table)
  val CMD_ENTRY_ENTER   = 5  // Check & claim reentry [arg0=entry_id, arg1=owner_tid]
  val CMD_ENTRY_EXIT    = 6  // Release reentry [arg0=entry_id, arg1=owner_tid], start cooldown
  val CMD_ENTRY_CLEAR   = 7  // Clear all ReentryCache entries
  val CMD_XCALL_ENTER   = 8  // (S/M-only) Arm cross-boundary watchdog [arg0=budget_cycles]
  val CMD_XCALL_EXIT    = 9  // (S/M-only) Disarm cross-boundary watchdog
  val CMD_SCHED_ADMIT   = 10 // Unified schedule check: [arg0=cand_tid, arg1=cand_entry, arg2=cand_domain] vs live segs + spilled segs + Move/Reentry caches
  val CMD_SLOT_CONFIG   = 11 // Program HW threadlet slot [arg0=slot, arg1=entry_id, arg2={budget[31:0], xcall[1], domain[15:0]}]
  val CMD_SLOT_OBJ      = 12 // Program HW threadlet slot obj [arg0=slot, arg1=obj_base, arg2=obj_len]
  val CMD_CLEAR_STATUS  = 13 // Clear sticky conflict/nonret_expired status bits
  val CMD_RESET_STATS   = 14 // Reset all 8 SecSched performance counters
  val CMD_CACHE_SYNC    = 15 // Force explicit sync/refill from LLC-backed physical table

  // Status bits returned on read of ssec_cmd / usec_cmd
  val ST_CONFLICT_MOVE    = 0
  val ST_CONFLICT_REENTRY = 1
  val ST_DIFF_DOMAIN      = 2
  val ST_NONRET_EXPIRED   = 3
  val ST_TABLE_FULL       = 4
  val ST_XCALL_ACTIVE     = 5
  val ST_CACHE_DIRTY      = 6

  // Shared LLC-backed physical table offsets (4KB frame, 64B cache-line aligned)
  //   +0x000 (64B): Header line: +0x00 epoch, +0x08 move_cnt, +0x10 reentry_cnt
  //   +0x040 (256B): 8 x 32B Move entries {base, len, owner_tid, valid}
  //   +0x140 (256B): 8 x 32B Reentry entries {entry_id, owner_tid, exit_cycle, flags}
  val HDR_OFFSET     = 0x000
  val MOVE_OFFSET    = 0x040
  val REENTRY_OFFSET = 0x140
  val ENTRY_BYTES    = 32
  val N_MOVE_CACHE   = 8
  val N_REENTRY_CACHE = 8
}

class MoveCacheEntry(implicit p: Parameters) extends CoreBundle()(p) {
  val valid     = Bool()
  val base      = UInt(xLen.W)
  val length    = UInt(xLen.W)
  val owner_tid = UInt(16.W)
}

class ReentryCacheEntry(implicit p: Parameters) extends CoreBundle()(p) {
  val occupied       = Bool()
  val cooldown_valid = Bool()
  val entry_id       = UInt(xLen.W)
  val owner_tid      = UInt(16.W)
  val exit_cycle     = UInt(xLen.W)
}

class SecSchedCSRIO(implicit p: Parameters) extends CoreBundle()(p) {
  val ctl              = Output(UInt(xLen.W))
  val cmd_status       = Output(UInt(xLen.W))
  val arg0             = Output(UInt(xLen.W))
  val arg1             = Output(UInt(xLen.W))
  val arg2             = Output(UInt(xLen.W))
  val tbl_base         = Output(UInt(xLen.W))
  val cur_domain       = Output(UInt(xLen.W))
  val reentry_cooldown = Output(UInt(xLen.W))
  val xcall_budget     = Output(UInt(xLen.W))
  val batch_limit      = Output(UInt(xLen.W))

  val stat_move_ok        = Output(UInt(xLen.W))
  val stat_move_conflict  = Output(UInt(xLen.W))
  val stat_reentry_ok     = Output(UInt(xLen.W))
  val stat_reentry_block  = Output(UInt(xLen.W))
  val stat_btb_flush      = Output(UInt(xLen.W))
  val stat_nonret_preempt = Output(UInt(xLen.W))
  val stat_cache_hit      = Output(UInt(xLen.W))
  val stat_cache_refill   = Output(UInt(xLen.W))

  val user_cfg_en = Output(Bool())
  val wen         = Input(Bool())
  val waddr       = Input(UInt(12.W))
  val wdata       = Input(UInt(xLen.W))
  val w_from_user = Input(Bool())
}

class SecSchedTMIO(implicit p: Parameters) extends CoreBundle()(p) {
  val slot_thread       = Input(Vec(threadSlotCount, UInt(threadIdLength.W)))
  val current_thread    = Input(UInt(threadIdLength.W))
  val thread_switched   = Input(Bool())
  val next_thread       = Input(UInt(threadIdLength.W))

  val sec_slot_blocked  = Output(UInt(threadSlotCount.W))
  val sec_batch_en      = Output(Bool())
  val sec_cur_domain    = Output(UInt(16.W))
  val sec_slot_domain   = Output(Vec(threadSlotCount, UInt(16.W)))
  val sec_force_preempt = Output(Bool())
}

class SecSchedUnit(implicit p: Parameters) extends CoreModule {
  val nMove    = SecCSRs.N_MOVE_CACHE
  val nReentry = SecCSRs.N_REENTRY_CACHE

  val io = IO(new Bundle {
    val csr            = new SecSchedCSRIO
    val tm             = new SecSchedTMIO
    val dmem           = new HellaCacheIO
    val prv            = Input(UInt(PRV.SZ.W))
    val cycle          = Input(UInt(xLen.W))
    val btb_flush_inc  = Input(Bool())

    // Live hardware segment snapshot from SegmentUnit (for Move intersection check)
    val live_seg_base  = Input(Vec(nSegRegs, UInt(xLen.W)))
    val live_seg_len   = Input(Vec(nSegRegs, UInt(xLen.W)))
    val live_seg_valid = Input(Vec(nSegRegs, Bool()))
    val live_tbl_base  = Input(UInt(xLen.W))
    val live_tbl_len   = Input(UInt(xLen.W))

    // TileLink coherence probe & self-evict from core D$ (keeps per-core cache coherent with LLC)
    val dcache_probe      = Input(Valid(UInt(paddrBits.W)))
    val dcache_self_evict = Input(Valid(UInt(paddrBits.W)))

    // Pipeline stall & non-return preemption trap output
    val busy              = Output(Bool())
    val nonret_trap_req   = Output(Bool())
    val nonret_trap_ack   = Input(Bool())
  })

  private def rangesOverlap(a: UInt, al: UInt, b: UInt, bl: UInt): Bool = {
    val aEnd = a +& al
    val bEnd = b +& bl
    (al =/= 0.U) && (bl =/= 0.U) && (Cat(0.U(1.W), a) < bEnd) && (Cat(0.U(1.W), b) < aEnd)
  }

  // ---------------------------------------------------------------------------
  // Control & Configuration Registers
  // ---------------------------------------------------------------------------
  val ctl_move_en       = RegInit(false.B)
  val ctl_reentry_en    = RegInit(false.B)
  val ctl_batch_en      = RegInit(false.B)
  val ctl_nonret_en     = RegInit(false.B)
  val ctl_nonret_tm     = RegInit(false.B)
  val ctl_tbl_en        = RegInit(false.B)
  val ctl_user_cfg      = RegInit(false.B)
  val ctl_nonret_sup_en = RegInit(false.B)

  val reg_arg0             = RegInit(0.U(xLen.W))
  val reg_arg1             = RegInit(0.U(xLen.W))
  val reg_arg2             = RegInit(0.U(xLen.W))
  val reg_tbl_base         = RegInit(0.U(xLen.W))
  val reg_cur_domain       = RegInit(0.U(16.W))
  val reg_reentry_cooldown = RegInit(0.U(xLen.W))
  val reg_batch_limit      = RegInit(8.U(16.W))
  val reg_batch_count      = RegInit(0.U(16.W))

  // Non-return cross-boundary watchdog state
  val xcall_active       = RegInit(false.B)
  val xcall_budget       = RegInit(0.U(32.W))
  val nonret_expired     = RegInit(false.B)
  val nonret_trap_pend   = RegInit(false.B)
  val nonret_tm_pulse    = RegInit(false.B)

  // Sticky / last-command status flags
  val st_conflict_move    = RegInit(false.B)
  val st_conflict_reentry = RegInit(false.B)
  val st_diff_domain      = RegInit(false.B)
  val st_table_full       = RegInit(false.B)
  val st_conflict_mask    = RegInit(0.U(8.W))

  // Per-core MoveCache & ReentryCache (coherent with LLC table via dcache_probe)
  val move_cache    = RegInit(VecInit(Seq.fill(nMove)(0.U.asTypeOf(new MoveCacheEntry))))
  val reentry_cache = RegInit(VecInit(Seq.fill(nReentry)(0.U.asTypeOf(new ReentryCacheEntry))))
  val cache_dirty   = RegInit(false.B)
  val local_epoch   = RegInit(0.U(xLen.W))

  // Per-hardware-threadlet-slot security metadata
  val slot_domain   = RegInit(VecInit(Seq.fill(threadSlotCount)(0.U(16.W))))
  val slot_entry    = RegInit(VecInit(Seq.fill(threadSlotCount)(0.U(xLen.W))))
  val slot_obj_base = RegInit(VecInit(Seq.fill(threadSlotCount)(0.U(xLen.W))))
  val slot_obj_len  = RegInit(VecInit(Seq.fill(threadSlotCount)(0.U(xLen.W))))
  val slot_xcall    = RegInit(VecInit(Seq.fill(threadSlotCount)(false.B)))
  val slot_budget   = RegInit(VecInit(Seq.fill(threadSlotCount)(0.U(32.W))))

  // Hardware performance counters
  val stat_move_ok        = RegInit(0.U(xLen.W))
  val stat_move_conflict  = RegInit(0.U(xLen.W))
  val stat_reentry_ok     = RegInit(0.U(xLen.W))
  val stat_reentry_block  = RegInit(0.U(xLen.W))
  val stat_btb_flush      = RegInit(0.U(xLen.W))
  val stat_nonret_preempt = RegInit(0.U(xLen.W))
  val stat_cache_hit      = RegInit(0.U(xLen.W))
  val stat_cache_refill   = RegInit(0.U(xLen.W))

  when (io.btb_flush_inc) {
    stat_btb_flush := stat_btb_flush + 1.U
  }

  // ---------------------------------------------------------------------------
  // TileLink Probe / Self-Evict Coherence Watcher on LLC Header Cache Line
  // ---------------------------------------------------------------------------
  val hdr_line_addr = reg_tbl_base(paddrBits - 1, 6)
  val tbl_configured = ctl_tbl_en && (reg_tbl_base =/= 0.U)
  val probe_hit = tbl_configured && io.dcache_probe.valid &&
    (io.dcache_probe.bits(paddrBits - 1, 6) === hdr_line_addr)
  val evict_hit = tbl_configured && io.dcache_self_evict.valid &&
    (io.dcache_self_evict.bits(paddrBits - 1, 6) === hdr_line_addr)

  when (probe_hit || evict_hit) {
    cache_dirty := true.B
  }

  // ---------------------------------------------------------------------------
  // Policy 4: Non-Return Cross-Boundary Preemption Watchdog
  // ---------------------------------------------------------------------------
  nonret_tm_pulse := false.B
  val count_priv_ok = (io.prv === PRV.U.U) || (ctl_nonret_sup_en && (io.prv === PRV.S.U))
  when (ctl_nonret_en && xcall_active && count_priv_ok) {
    when (xcall_budget <= 1.U) {
      xcall_budget        := 0.U
      xcall_active        := false.B
      nonret_expired      := true.B
      stat_nonret_preempt := stat_nonret_preempt + 1.U
      when (ctl_nonret_tm) {
        nonret_tm_pulse := true.B
      }.otherwise {
        nonret_trap_pend := true.B
      }
    }.otherwise {
      xcall_budget := xcall_budget - 1.U
    }
  }
  when (io.nonret_trap_ack) {
    nonret_trap_pend := false.B
  }
  io.nonret_trap_req := nonret_trap_pend

  // ---------------------------------------------------------------------------
  // Policy 1/2/3 Hardware ThreadManager Integration (Combinational 1-Cycle Check)
  // ---------------------------------------------------------------------------
  val sec_slot_blocked_vec = Wire(Vec(threadSlotCount, Bool()))
  for (s <- 0 until threadSlotCount) {
    val tid16 = io.tm.slot_thread(s).pad(16)
    val move_hit_vec = VecInit((0 until nMove).map { m =>
      move_cache(m).valid &&
      (move_cache(m).owner_tid =/= tid16) &&
      rangesOverlap(slot_obj_base(s), slot_obj_len(s), move_cache(m).base, move_cache(m).length)
    })
    val move_blk = ctl_move_en && (slot_obj_len(s) =/= 0.U) && move_hit_vec.asUInt.orR

    val re_hit_vec = VecInit((0 until nReentry).map { r =>
      val ent = reentry_cache(r)
      val same_id = (slot_entry(s) =/= 0.U) && (ent.entry_id === slot_entry(s))
      val occ_blk = ent.occupied && (ent.owner_tid =/= tid16)
      val cd_blk  = ent.cooldown_valid && (reg_reentry_cooldown =/= 0.U) &&
                    ((io.cycle - ent.exit_cycle) < reg_reentry_cooldown)
      same_id && (occ_blk || cd_blk)
    })
    val re_blk = ctl_reentry_en && (slot_entry(s) =/= 0.U) && re_hit_vec.asUInt.orR

    sec_slot_blocked_vec(s) := move_blk || re_blk
  }

  // Track domain batching fairness counter on hardware threadlet switches
  when (io.tm.thread_switched) {
    val next_hits = VecInit((0 until threadSlotCount).map(s => io.tm.slot_thread(s) === io.tm.next_thread)).asUInt
    val next_slot = PriorityEncoder(next_hits)
    val next_dom  = Mux(next_hits.orR, slot_domain(next_slot), reg_cur_domain)
    when (next_dom === reg_cur_domain) {
      reg_batch_count := reg_batch_count + 1.U
    }.otherwise {
      reg_cur_domain  := next_dom
      reg_batch_count := 0.U
    }
    when (next_hits.orR && slot_xcall(next_slot) && slot_budget(next_slot) =/= 0.U) {
      xcall_active := true.B
      xcall_budget := slot_budget(next_slot)
    }
  }

  io.tm.sec_slot_blocked  := sec_slot_blocked_vec.asUInt
  io.tm.sec_batch_en      := ctl_batch_en && (reg_batch_limit === 0.U || reg_batch_count < reg_batch_limit)
  io.tm.sec_cur_domain    := reg_cur_domain
  io.tm.sec_slot_domain   := slot_domain
  io.tm.sec_force_preempt := nonret_tm_pulse

  // ---------------------------------------------------------------------------
  // LLC-Backed Table Refill, Write-Through, and Spilled-Segment Scan FSM
  // ---------------------------------------------------------------------------
  val s_idle :: s_sync_hdr_req :: s_sync_hdr_wait :: s_sync_move_req :: s_sync_move_wait :: s_sync_re_req :: s_sync_re_wait :: s_exec_cmd :: s_spill_req :: s_spill_wait :: s_wb_entry_req :: s_wb_entry_wait :: s_wb_hdr_req :: s_wb_hdr_wait :: Nil = Enum(14)

  val state        = RegInit(s_idle)
  val pending_cmd  = RegInit(0.U(5.W))
  val pending_a0   = RegInit(0.U(xLen.W))
  val pending_a1   = RegInit(0.U(xLen.W))
  val pending_a2   = RegInit(0.U(xLen.W))
  val fsm_idx      = RegInit(0.U(8.W))
  val fsm_word     = RegInit(0.U(2.W))
  val tmp_w0       = RegInit(0.U(xLen.W))
  val tmp_w1       = RegInit(0.U(xLen.W))
  val tmp_w2       = RegInit(0.U(xLen.W))
  val tmp_w3       = RegInit(0.U(xLen.W))
  val wb_is_move   = RegInit(true.B)
  val wb_slot_idx  = RegInit(0.U(4.W))
  val wb_clear_all = RegInit(false.B)
  val spill_idx    = RegInit(0.U(16.W))
  val spill_hit    = RegInit(false.B)

  io.busy := (state =/= s_idle)

  // Default D$ port (physical cached accesses -> automatically coherent via L2/LLC!)
  io.dmem.req.valid             := false.B
  io.dmem.req.bits.addr         := 0.U
  io.dmem.req.bits.tag          := 0.U
  io.dmem.req.bits.cmd          := M_XRD
  io.dmem.req.bits.size         := 3.U // 8-byte doubleword
  io.dmem.req.bits.signed       := false.B
  io.dmem.req.bits.dprv         := PRV.M.U
  io.dmem.req.bits.dv           := false.B
  io.dmem.req.bits.phys         := true.B
  io.dmem.req.bits.no_alloc     := false.B
  io.dmem.req.bits.no_xcpt      := true.B
  io.dmem.req.bits.no_resp      := false.B
  io.dmem.req.bits.data         := 0.U
  io.dmem.req.bits.mask         := "hFF".U
  io.dmem.s1_kill               := false.B
  io.dmem.s1_data.data          := 0.U
  io.dmem.s1_data.mask          := "hFF".U
  io.dmem.s2_kill               := false.B
  io.dmem.keep_clock_enabled    := io.busy
  io.dmem.dcache_print_enable   := false.B
  io.dmem.dcache_monitor.valid  := false.B
  io.dmem.dcache_monitor.bits   := 0.U.asTypeOf(io.dmem.dcache_monitor.bits)

  val s1_wdata = RegInit(0.U(xLen.W))
  val dmem_req_addr = WireDefault(0.U(paddrBits.W))
  val dmem_req_cmd  = WireDefault(M_XRD)
  val dmem_req_val  = WireDefault(false.B)
  val dmem_req_data = WireDefault(0.U(xLen.W))

  io.dmem.req.valid     := dmem_req_val
  io.dmem.req.bits.addr := dmem_req_addr
  io.dmem.req.bits.cmd  := dmem_req_cmd
  io.dmem.req.bits.data := dmem_req_data
  io.dmem.s1_data.data  := s1_wdata
  when (io.dmem.req.fire) {
    s1_wdata := dmem_req_data
  }

  // Helper: check a single [base, len] against MoveCache for candidate owner_tid
  private def checkRangeVsMoveCache(base: UInt, len: UInt, candTid: UInt): UInt = {
    VecInit((0 until nMove).map { m =>
      move_cache(m).valid &&
      (move_cache(m).owner_tid =/= candTid) &&
      rangesOverlap(base, len, move_cache(m).base, move_cache(m).length)
    }).asUInt
  }

  // Helper: check all 8 live hardware segment registers against MoveCache
  private def checkLiveSegsVsMoveCache(candTid: UInt): UInt = {
    val perMove = (0 until nMove).map { m =>
      val segHit = VecInit((0 until nSegRegs).map { i =>
        io.live_seg_valid(i) &&
        rangesOverlap(io.live_seg_base(i), io.live_seg_len(i), move_cache(m).base, move_cache(m).length)
      }).asUInt.orR
      move_cache(m).valid && (move_cache(m).owner_tid =/= candTid) && segHit
    }
    VecInit(perMove).asUInt
  }

  // Helper: check entry_id against ReentryCache for candidate owner_tid
  private def checkEntryVsReentryCache(eid: UInt, candTid: UInt): UInt = {
    VecInit((0 until nReentry).map { r =>
      val ent = reentry_cache(r)
      val same = (eid =/= 0.U) && (ent.entry_id === eid)
      val occ  = ent.occupied && (ent.owner_tid =/= candTid)
      val cd   = ent.cooldown_valid && (reg_reentry_cooldown =/= 0.U) &&
                 ((io.cycle - ent.exit_cycle) < reg_reentry_cooldown)
      same && (occ || cd)
    }).asUInt
  }

  // ---------------------------------------------------------------------------
  // CSR Write Decode (1-cycle synchronous commands or FSM dispatch)
  // ---------------------------------------------------------------------------
  val csr_cmd_fire = WireDefault(false.B)
  val csr_cmd_val  = WireDefault(0.U(5.W))

  when (io.csr.wen) {
    val a = io.csr.waddr
    val d = io.csr.wdata
    val fromUser = io.csr.w_from_user

    when (a === SecCSRs.ssec_ctl.U && !fromUser) {
      ctl_move_en       := d(SecCSRs.CTL_MOVE_EN_BIT)
      ctl_reentry_en    := d(SecCSRs.CTL_REENTRY_EN_BIT)
      ctl_batch_en      := d(SecCSRs.CTL_BATCH_EN_BIT)
      ctl_nonret_en     := d(SecCSRs.CTL_NONRET_EN_BIT)
      ctl_nonret_tm     := d(SecCSRs.CTL_NONRET_TM_BIT)
      ctl_tbl_en        := d(SecCSRs.CTL_TBL_EN_BIT)
      ctl_user_cfg      := d(SecCSRs.CTL_USER_CFG_BIT)
      ctl_nonret_sup_en := d(SecCSRs.CTL_NONRET_SUP_EN_BIT)
    }.elsewhen (a === SecCSRs.ssec_tbl_base.U && !fromUser) {
      // 64-byte cache-line aligned physical address
      reg_tbl_base := Cat(d(xLen - 1, 6), 0.U(6.W))
      cache_dirty  := (d =/= 0.U)
    }.elsewhen (a === SecCSRs.ssec_arg0.U || (a === SecCSRs.usec_arg0.U && (!fromUser || ctl_user_cfg))) {
      reg_arg0 := d
    }.elsewhen (a === SecCSRs.ssec_arg1.U || (a === SecCSRs.usec_arg1.U && (!fromUser || ctl_user_cfg))) {
      reg_arg1 := d
    }.elsewhen (a === SecCSRs.ssec_arg2.U || (a === SecCSRs.usec_arg2.U && (!fromUser || ctl_user_cfg))) {
      reg_arg2 := d
    }.elsewhen (a === SecCSRs.ssec_cur_domain.U || (a === SecCSRs.usec_cur_domain.U && (!fromUser || ctl_user_cfg))) {
      reg_cur_domain  := d(15, 0)
      reg_batch_count := 0.U
    }.elsewhen (a === SecCSRs.ssec_reentry_cooldown.U && !fromUser) {
      reg_reentry_cooldown := d
    }.elsewhen (a === SecCSRs.ssec_batch_limit.U && !fromUser) {
      reg_batch_limit := d(15, 0)
    }.elsewhen (a === SecCSRs.ssec_stat_move_ok.U && !fromUser) {
      stat_move_ok := d
    }.elsewhen (a === SecCSRs.ssec_stat_move_conflict.U && !fromUser) {
      stat_move_conflict := d
    }.elsewhen (a === SecCSRs.ssec_stat_reentry_ok.U && !fromUser) {
      stat_reentry_ok := d
    }.elsewhen (a === SecCSRs.ssec_stat_reentry_block.U && !fromUser) {
      stat_reentry_block := d
    }.elsewhen (a === SecCSRs.ssec_stat_btb_flush.U && !fromUser) {
      stat_btb_flush := d
    }.elsewhen (a === SecCSRs.ssec_stat_nonret_preempt.U && !fromUser) {
      stat_nonret_preempt := d
    }.elsewhen (a === SecCSRs.ssec_stat_cache_hit.U && !fromUser) {
      stat_cache_hit := d
    }.elsewhen (a === SecCSRs.ssec_stat_cache_refill.U && !fromUser) {
      stat_cache_refill := d
    }.elsewhen (a === SecCSRs.ssec_cmd.U || (a === SecCSRs.usec_cmd.U && (!fromUser || ctl_user_cfg))) {
      val cmd = d(4, 0)
      // Strictly protect cross-boundary watchdog (XCALL_ENTER/EXIT) from U-mode!
      val is_xcall_cmd = (cmd === SecCSRs.CMD_XCALL_ENTER.U) || (cmd === SecCSRs.CMD_XCALL_EXIT.U)
      when (!(fromUser && is_xcall_cmd)) {
        when (cmd === SecCSRs.CMD_CLEAR_STATUS.U) {
          st_conflict_move    := false.B
          st_conflict_reentry := false.B
          st_diff_domain      := false.B
          st_table_full       := false.B
          st_conflict_mask    := 0.U
          nonret_expired      := false.B
          nonret_trap_pend    := false.B
        }.elsewhen (cmd === SecCSRs.CMD_RESET_STATS.U && !fromUser) {
          stat_move_ok        := 0.U
          stat_move_conflict  := 0.U
          stat_reentry_ok     := 0.U
          stat_reentry_block  := 0.U
          stat_btb_flush      := 0.U
          stat_nonret_preempt := 0.U
          stat_cache_hit      := 0.U
          stat_cache_refill   := 0.U
        }.elsewhen (cmd === SecCSRs.CMD_XCALL_ENTER.U) {
          xcall_active     := (reg_arg0(31, 0) =/= 0.U)
          xcall_budget     := reg_arg0(31, 0)
          nonret_expired   := false.B
          nonret_trap_pend := false.B
        }.elsewhen (cmd === SecCSRs.CMD_XCALL_EXIT.U) {
          xcall_active     := false.B
          xcall_budget     := 0.U
          nonret_trap_pend := false.B
        }.elsewhen (cmd === SecCSRs.CMD_SLOT_CONFIG.U) {
          val s = reg_arg0(threadSlotIdLength - 1, 0)
          slot_entry(s)  := reg_arg1
          slot_domain(s) := reg_arg2(15, 0)
          slot_xcall(s)  := reg_arg2(16)
          slot_budget(s) := reg_arg2(48, 17)
        }.elsewhen (cmd === SecCSRs.CMD_SLOT_OBJ.U) {
          val s = reg_arg0(threadSlotIdLength - 1, 0)
          slot_obj_base(s) := reg_arg1
          slot_obj_len(s)  := reg_arg2
        }.otherwise {
          csr_cmd_fire := true.B
          csr_cmd_val  := cmd
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Command Execution & LLC Coherent Sync FSM
  // ---------------------------------------------------------------------------
  val needs_sync = tbl_configured && (cache_dirty || (csr_cmd_val === SecCSRs.CMD_CACHE_SYNC.U))

  switch (state) {
    is (s_idle) {
      when (csr_cmd_fire) {
        pending_cmd := csr_cmd_val
        pending_a0  := reg_arg0
        pending_a1  := reg_arg1
        pending_a2  := reg_arg2
        when (needs_sync) {
          stat_cache_refill := stat_cache_refill + 1.U
          fsm_idx           := 0.U
          fsm_word          := 0.U
          state             := s_sync_hdr_req
        }.otherwise {
          when (csr_cmd_val =/= SecCSRs.CMD_CACHE_SYNC.U) {
            stat_cache_hit := stat_cache_hit + 1.U
          }
          state := s_exec_cmd
        }
      }
    }

    // Read LLC Coherence Header Line (tbl_base + 0) -> places line in Shared state in L1!
    is (s_sync_hdr_req) {
      dmem_req_val  := true.B
      dmem_req_cmd  := M_XRD
      dmem_req_addr := reg_tbl_base(paddrBits - 1, 0)
      when (io.dmem.req.fire) {
        state := s_sync_hdr_wait
      }
    }
    is (s_sync_hdr_wait) {
      when (io.dmem.s2_nack) {
        state := s_sync_hdr_req
      }.elsewhen (io.dmem.resp.valid) {
        local_epoch := io.dmem.resp.bits.data
        fsm_idx     := 0.U
        fsm_word    := 0.U
        state       := s_sync_move_req
      }
    }

    // Refill 8 MoveCache entries from LLC (tbl_base + 0x040 + idx*32)
    is (s_sync_move_req) {
      dmem_req_val  := true.B
      dmem_req_cmd  := M_XRD
      dmem_req_addr := reg_tbl_base(paddrBits - 1, 0) + SecCSRs.MOVE_OFFSET.U + (fsm_idx << 5) + (fsm_word << 3)
      when (io.dmem.req.fire) {
        state := s_sync_move_wait
      }
    }
    is (s_sync_move_wait) {
      when (io.dmem.s2_nack) {
        state := s_sync_move_req
      }.elsewhen (io.dmem.resp.valid) {
        val d = io.dmem.resp.bits.data
        when (fsm_word === 0.U) { tmp_w0 := d; fsm_word := 1.U; state := s_sync_move_req }
        .elsewhen (fsm_word === 1.U) { tmp_w1 := d; fsm_word := 2.U; state := s_sync_move_req }
        .elsewhen (fsm_word === 2.U) { tmp_w2 := d; fsm_word := 3.U; state := s_sync_move_req }
        .otherwise {
          val m = fsm_idx(log2Ceil(nMove) - 1, 0)
          move_cache(m).base      := tmp_w0
          move_cache(m).length    := tmp_w1
          move_cache(m).owner_tid := tmp_w2(15, 0)
          move_cache(m).valid     := d(0)
          fsm_word := 0.U
          when (fsm_idx === (nMove - 1).U) {
            fsm_idx := 0.U
            state   := s_sync_re_req
          }.otherwise {
            fsm_idx := fsm_idx + 1.U
            state   := s_sync_move_req
          }
        }
      }
    }

    // Refill 8 ReentryCache entries from LLC (tbl_base + 0x140 + idx*32)
    is (s_sync_re_req) {
      dmem_req_val  := true.B
      dmem_req_cmd  := M_XRD
      dmem_req_addr := reg_tbl_base(paddrBits - 1, 0) + SecCSRs.REENTRY_OFFSET.U + (fsm_idx << 5) + (fsm_word << 3)
      when (io.dmem.req.fire) {
        state := s_sync_re_wait
      }
    }
    is (s_sync_re_wait) {
      when (io.dmem.s2_nack) {
        state := s_sync_re_req
      }.elsewhen (io.dmem.resp.valid) {
        val d = io.dmem.resp.bits.data
        when (fsm_word === 0.U) { tmp_w0 := d; fsm_word := 1.U; state := s_sync_re_req }
        .elsewhen (fsm_word === 1.U) { tmp_w1 := d; fsm_word := 2.U; state := s_sync_re_req }
        .elsewhen (fsm_word === 2.U) { tmp_w2 := d; fsm_word := 3.U; state := s_sync_re_req }
        .otherwise {
          val r = fsm_idx(log2Ceil(nReentry) - 1, 0)
          reentry_cache(r).entry_id       := tmp_w0
          reentry_cache(r).owner_tid      := tmp_w1(15, 0)
          reentry_cache(r).exit_cycle     := tmp_w2
          reentry_cache(r).occupied       := d(0)
          reentry_cache(r).cooldown_valid := d(1)
          fsm_word := 0.U
          when (fsm_idx === (nReentry - 1).U) {
            cache_dirty := false.B
            state       := Mux(pending_cmd === SecCSRs.CMD_CACHE_SYNC.U, s_idle, s_exec_cmd)
          }.otherwise {
            fsm_idx := fsm_idx + 1.U
            state   := s_sync_re_req
          }
        }
      }
    }

    // Execute command locally against coherent MoveCache / ReentryCache
    is (s_exec_cmd) {
      st_table_full := false.B
      when (pending_cmd === SecCSRs.CMD_MOVE_CHECK.U) {
        val candTid = pending_a2(15, 0)
        // If arg1 > 0, check explicit [arg0, arg1); else check all live HW segs (+ spilled segs if any)
        val mask = Mux(pending_a1 =/= 0.U,
          checkRangeVsMoveCache(pending_a0, pending_a1, candTid),
          checkLiveSegsVsMoveCache(candTid))
        val hit = mask.orR
        st_conflict_move := hit
        st_conflict_mask := mask
        when (hit) {
          stat_move_conflict := stat_move_conflict + 1.U
          state := s_idle
        }.elsewhen (pending_a1 === 0.U && io.live_tbl_len =/= 0.U && io.live_tbl_base =/= 0.U) {
          // 1.B: Spilled segments exist -> scan all spilled segments in memory table!
          spill_idx := 0.U
          spill_hit := false.B
          fsm_word  := 0.U
          state     := s_spill_req
        }.otherwise {
          stat_move_ok := stat_move_ok + 1.U
          state := s_idle
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_MOVE_REGISTER.U) {
        val ownerTid = pending_a2(15, 0)
        val liveHit  = checkRangeVsMoveCache(pending_a0, pending_a1, ownerTid)
        // Also check whether local live HW segments of another thread overlap [arg0, arg1)
        val segOverlap = VecInit((0 until nSegRegs).map { i =>
          io.live_seg_valid(i) &&
          rangesOverlap(io.live_seg_base(i), io.live_seg_len(i), pending_a0, pending_a1)
        }).asUInt.orR
        // Find free slot in MoveCache
        val freeMask = VecInit(move_cache.map(!_.valid)).asUInt
        val freeIdx  = PriorityEncoder(freeMask)
        when (liveHit.orR) {
          st_conflict_move   := true.B
          st_conflict_mask   := liveHit
          stat_move_conflict := stat_move_conflict + 1.U
          state              := s_idle
        }.elsewhen (!freeMask.orR) {
          st_table_full := true.B
          state         := s_idle
        }.otherwise {
          st_conflict_move := false.B
          st_conflict_mask := Mux(segOverlap, 1.U, 0.U)
          move_cache(freeIdx).valid     := true.B
          move_cache(freeIdx).base      := pending_a0
          move_cache(freeIdx).length    := pending_a1
          move_cache(freeIdx).owner_tid := ownerTid
          stat_move_ok                  := stat_move_ok + 1.U
          when (tbl_configured) {
            wb_is_move   := true.B
            wb_clear_all := false.B
            wb_slot_idx  := freeIdx
            tmp_w0       := pending_a0
            tmp_w1       := pending_a1
            tmp_w2       := ownerTid
            tmp_w3       := 1.U
            fsm_word     := 0.U
            state        := s_wb_entry_req
          }.otherwise {
            state := s_idle
          }
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_MOVE_RELEASE.U) {
        val matchMask = VecInit((0 until nMove).map { m =>
          move_cache(m).valid && (move_cache(m).base === pending_a0) &&
          (pending_a1 === 0.U || move_cache(m).length === pending_a1)
        }).asUInt
        val mIdx = PriorityEncoder(matchMask)
        when (matchMask.orR) {
          move_cache(mIdx).valid := false.B
          when (tbl_configured) {
            wb_is_move   := true.B
            wb_clear_all := false.B
            wb_slot_idx  := mIdx
            tmp_w0       := 0.U
            tmp_w1       := 0.U
            tmp_w2       := 0.U
            tmp_w3       := 0.U
            fsm_word     := 0.U
            state        := s_wb_entry_req
          }.otherwise {
            state := s_idle
          }
        }.otherwise {
          state := s_idle
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_MOVE_CLEAR.U) {
        move_cache.foreach(_.valid := false.B)
        st_conflict_move := false.B
        when (tbl_configured) {
          wb_is_move   := true.B
          wb_clear_all := true.B
          wb_slot_idx  := 0.U
          tmp_w0       := 0.U; tmp_w1 := 0.U; tmp_w2 := 0.U; tmp_w3 := 0.U
          fsm_word     := 0.U
          state        := s_wb_entry_req
        }.otherwise {
          state := s_idle
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_ENTRY_ENTER.U) {
        val eid      = pending_a0
        val ownerTid = pending_a1(15, 0)
        val blkMask  = checkEntryVsReentryCache(eid, ownerTid)
        // Check if this owner already occupies this entry (resuming after preemption -> ALLOWED!)
        val resumeMask = VecInit((0 until nReentry).map { r =>
          reentry_cache(r).occupied && (reentry_cache(r).entry_id === eid) &&
          (reentry_cache(r).owner_tid === ownerTid)
        }).asUInt
        val reuseMask = VecInit((0 until nReentry).map { r =>
          !reentry_cache(r).occupied && (reentry_cache(r).entry_id === eid)
        }).asUInt
        val freeMask = VecInit((0 until nReentry).map { r =>
          !reentry_cache(r).occupied && !reentry_cache(r).cooldown_valid
        }).asUInt
        val anyFreeMask = VecInit(reentry_cache.map(!_.occupied)).asUInt
        val allocIdx = Mux(reuseMask.orR, PriorityEncoder(reuseMask),
                       Mux(freeMask.orR,  PriorityEncoder(freeMask), PriorityEncoder(anyFreeMask)))

        when (blkMask.orR) {
          st_conflict_reentry := true.B
          st_conflict_mask    := blkMask
          stat_reentry_block  := stat_reentry_block + 1.U
          state               := s_idle
        }.elsewhen (resumeMask.orR) {
          st_conflict_reentry := false.B
          stat_reentry_ok     := stat_reentry_ok + 1.U
          state               := s_idle
        }.elsewhen (!anyFreeMask.orR) {
          st_table_full := true.B
          state         := s_idle
        }.otherwise {
          st_conflict_reentry              := false.B
          reentry_cache(allocIdx).occupied := true.B
          reentry_cache(allocIdx).cooldown_valid := false.B
          reentry_cache(allocIdx).entry_id  := eid
          reentry_cache(allocIdx).owner_tid := ownerTid
          reentry_cache(allocIdx).exit_cycle := 0.U
          stat_reentry_ok                   := stat_reentry_ok + 1.U
          when (tbl_configured) {
            wb_is_move   := false.B
            wb_clear_all := false.B
            wb_slot_idx  := allocIdx
            tmp_w0       := eid
            tmp_w1       := ownerTid
            tmp_w2       := 0.U
            tmp_w3       := 1.U // occupied=1, cooldown_valid=0
            fsm_word     := 0.U
            state        := s_wb_entry_req
          }.otherwise {
            state := s_idle
          }
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_ENTRY_EXIT.U) {
        val eid      = pending_a0
        val ownerTid = pending_a1(15, 0)
        val matchMask = VecInit((0 until nReentry).map { r =>
          reentry_cache(r).occupied && (reentry_cache(r).entry_id === eid) &&
          (ownerTid === 0.U || reentry_cache(r).owner_tid === ownerTid)
        }).asUInt
        val rIdx = PriorityEncoder(matchMask)
        when (matchMask.orR) {
          val useCd = (reg_reentry_cooldown =/= 0.U)
          reentry_cache(rIdx).occupied       := false.B
          reentry_cache(rIdx).cooldown_valid := useCd
          reentry_cache(rIdx).exit_cycle     := io.cycle
          when (tbl_configured) {
            wb_is_move   := false.B
            wb_clear_all := false.B
            wb_slot_idx  := rIdx
            tmp_w0       := eid
            tmp_w1       := reentry_cache(rIdx).owner_tid
            tmp_w2       := io.cycle
            tmp_w3       := Mux(useCd, 2.U, 0.U) // occupied=0, cooldown_valid=useCd
            fsm_word     := 0.U
            state        := s_wb_entry_req
          }.otherwise {
            state := s_idle
          }
        }.otherwise {
          state := s_idle
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_ENTRY_CLEAR.U) {
        reentry_cache.foreach { r =>
          r.occupied       := false.B
          r.cooldown_valid := false.B
        }
        st_conflict_reentry := false.B
        when (tbl_configured) {
          wb_is_move   := false.B
          wb_clear_all := true.B
          wb_slot_idx  := 0.U
          tmp_w0       := 0.U; tmp_w1 := 0.U; tmp_w2 := 0.U; tmp_w3 := 0.U
          fsm_word     := 0.U
          state        := s_wb_entry_req
        }.otherwise {
          state := s_idle
        }

      }.elsewhen (pending_cmd === SecCSRs.CMD_SCHED_ADMIT.U) {
        // Unified schedule-time check: arg0=cand_tid, arg1=cand_entry, arg2=cand_domain
        val candTid = pending_a0(15, 0)
        val candEnt = pending_a1
        val candDom = pending_a2(15, 0)
        val mMask   = Mux(ctl_move_en, checkLiveSegsVsMoveCache(candTid), 0.U)
        val rMask   = Mux(ctl_reentry_en, checkEntryVsReentryCache(candEnt, candTid), 0.U)
        val diffDom = (candDom =/= reg_cur_domain)
        st_conflict_move    := mMask.orR
        st_conflict_reentry := rMask.orR
        st_diff_domain      := diffDom
        st_conflict_mask    := mMask | rMask
        when (mMask.orR) { stat_move_conflict := stat_move_conflict + 1.U }
        when (rMask.orR) { stat_reentry_block := stat_reentry_block + 1.U }

        when (ctl_move_en && !mMask.orR && io.live_tbl_len =/= 0.U && io.live_tbl_base =/= 0.U) {
          // 1.B: Check all spilled segments in SegmentUnit's physical spill table too!
          spill_idx := 0.U
          spill_hit := false.B
          fsm_word  := 0.U
          state     := s_spill_req
        }.otherwise {
          when (ctl_move_en && !mMask.orR) { stat_move_ok := stat_move_ok + 1.U }
          when (ctl_reentry_en && !rMask.orR && candEnt =/= 0.U) { stat_reentry_ok := stat_reentry_ok + 1.U }
          state := s_idle
        }

      }.otherwise {
        state := s_idle
      }
    }

    // 1.B: Walk all spilled segments in SegmentUnit's memory table and check against MoveCache
    is (s_spill_req) {
      dmem_req_val  := true.B
      dmem_req_cmd  := M_XRD
      dmem_req_addr := io.live_tbl_base(paddrBits - 1, 0) + (spill_idx << SegCSRs.ENTRY_SHIFT) + (fsm_word << 3)
      when (io.dmem.req.fire) {
        state := s_spill_wait
      }
    }
    is (s_spill_wait) {
      when (io.dmem.s2_nack) {
        state := s_spill_req
      }.elsewhen (io.dmem.resp.valid) {
        val d = io.dmem.resp.bits.data
        when (fsm_word === 0.U) { tmp_w0 := d; fsm_word := 1.U; state := s_spill_req }
        .elsewhen (fsm_word === 1.U) { tmp_w1 := d; fsm_word := 2.U; state := s_spill_req }
        .otherwise {
          val validSpill = d(SegCSRs.PERM_V_BIT)
          val candTid = Mux(pending_cmd === SecCSRs.CMD_SCHED_ADMIT.U, pending_a0(15, 0), pending_a2(15, 0))
          val hitMask = Mux(validSpill, checkRangeVsMoveCache(tmp_w0, tmp_w1, candTid), 0.U)
          fsm_word := 0.U
          when (hitMask.orR) {
            st_conflict_move   := true.B
            st_conflict_mask   := st_conflict_mask | hitMask
            stat_move_conflict := stat_move_conflict + 1.U
            state              := s_idle
          }.elsewhen (spill_idx + 1.U >= io.live_tbl_len) {
            stat_move_ok := stat_move_ok + 1.U
            state        := s_idle
          }.otherwise {
            spill_idx := spill_idx + 1.U
            state     := s_spill_req
          }
        }
      }
    }

    // Write-through updated Move or Reentry entry to LLC-backed physical table
    is (s_wb_entry_req) {
      val tblOff = Mux(wb_is_move, SecCSRs.MOVE_OFFSET.U, SecCSRs.REENTRY_OFFSET.U)
      val wval = MuxLookup(fsm_word, 0.U)(Seq(
        0.U -> tmp_w0,
        1.U -> tmp_w1,
        2.U -> tmp_w2,
        3.U -> tmp_w3
      ))
      dmem_req_val  := true.B
      dmem_req_cmd  := M_XWR
      dmem_req_addr := reg_tbl_base(paddrBits - 1, 0) + tblOff + (wb_slot_idx << 5) + (fsm_word << 3)
      dmem_req_data := wval
      when (io.dmem.req.fire) {
        state := s_wb_entry_wait
      }
    }
    is (s_wb_entry_wait) {
      when (io.dmem.s2_nack) {
        state := s_wb_entry_req
      }.elsewhen (io.dmem.resp.valid) {
        when (fsm_word === 3.U) {
          fsm_word := 0.U
          when (wb_clear_all && wb_slot_idx < (nMove - 1).U) {
            wb_slot_idx := wb_slot_idx + 1.U
            state       := s_wb_entry_req
          }.otherwise {
            state := s_wb_hdr_req
          }
        }.otherwise {
          fsm_word := fsm_word + 1.U
          state    := s_wb_entry_req
        }
      }
    }

    // Bump global_epoch in Header Line (tbl_base + 0) -> triggers TileLink probe to peer cores!
    is (s_wb_hdr_req) {
      dmem_req_val  := true.B
      dmem_req_cmd  := M_XWR
      dmem_req_addr := reg_tbl_base(paddrBits - 1, 0) + SecCSRs.HDR_OFFSET.U
      dmem_req_data := local_epoch + 1.U
      when (io.dmem.req.fire) {
        state := s_wb_hdr_wait
      }
    }
    is (s_wb_hdr_wait) {
      when (io.dmem.s2_nack) {
        state := s_wb_hdr_req
      }.elsewhen (io.dmem.resp.valid) {
        local_epoch := local_epoch + 1.U
        state       := s_idle
      }
    }
  }

  // ---------------------------------------------------------------------------
  // CSR Read Outputs
  // ---------------------------------------------------------------------------
  val move_count = PopCount(move_cache.map(_.valid))
  io.csr.ctl := Cat(
    0.U((xLen - 8).W),
    ctl_nonret_sup_en,
    ctl_user_cfg,
    ctl_tbl_en,
    ctl_nonret_tm,
    ctl_nonret_en,
    ctl_batch_en,
    ctl_reentry_en,
    ctl_move_en
  )
  io.csr.cmd_status := Cat(
    0.U((xLen - 48).W),
    move_count.pad(16),
    reg_cur_domain,
    st_conflict_mask,
    0.U(1.W),
    cache_dirty,
    xcall_active,
    st_table_full,
    nonret_expired,
    st_diff_domain,
    st_conflict_reentry,
    st_conflict_move
  )
  io.csr.arg0                := reg_arg0
  io.csr.arg1                := reg_arg1
  io.csr.arg2                := reg_arg2
  io.csr.tbl_base            := reg_tbl_base
  io.csr.cur_domain          := reg_cur_domain
  io.csr.reentry_cooldown    := reg_reentry_cooldown
  io.csr.xcall_budget        := xcall_budget
  io.csr.batch_limit         := reg_batch_limit
  io.csr.stat_move_ok        := stat_move_ok
  io.csr.stat_move_conflict  := stat_move_conflict
  io.csr.stat_reentry_ok     := stat_reentry_ok
  io.csr.stat_reentry_block  := stat_reentry_block
  io.csr.stat_btb_flush      := stat_btb_flush
  io.csr.stat_nonret_preempt := stat_nonret_preempt
  io.csr.stat_cache_hit      := stat_cache_hit
  io.csr.stat_cache_refill   := stat_cache_refill
  io.csr.user_cfg_en         := ctl_user_cfg
}
