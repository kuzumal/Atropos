// See LICENSE.Berkeley for license details.
// Mondrian Memory Protection (MMP) baseline hardware unit for Rocket-Chip
// (Witchel et al., ASPLOS 2002 / SOSP 2005).
//
// Faithful standalone baseline (mutually exclusive with SegIsolation/SecSched and MPK):
//   - 4-byte word granularity protection via a memory-resident compressed multi-level
//     Permissions Table (4 internal radix levels covering 48-bit Sv48 VA space:
//     512GiB -> 1GiB -> 2MiB -> 4KiB + 256B leaf word-perm tables of 32 x 64-bit
//     entries = 32 x 2-bit permissions per 128B block).
//   - 32-entry fully-associative PDID-tagged Permissions Lookaside Buffer (PLB):
//     domain switches (PDID + PMTB) do NOT flush the PLB.
//   - Hardware DCache-backed Permissions Table Walker (SimpleHellaCacheIF).
//   - Userspace-accessible custom instructions (mmp.switch, mmp.rdpdid, mmp.flush)
//     and CSRs (gated by smmp_ctl.USER_CFG for low-intrusion LoomOS evaluation).

package freechips.rocketchip.rocket

import chisel3._
import chisel3.util._
import org.chipsalliance.cde.config.Parameters
import freechips.rocketchip.tile._

object MMPCSRs {
  // Supervisor custom R/W CSRs (0x5C0..0x5C3, 0x5E0..0x5E5)
  // Mutually exclusive with SegCSRs / SecCSRs / MPKCSRs.
  val smmp_ctl             = 0x5C0
  val smmp_pdid            = 0x5C1
  val smmp_pmtb            = 0x5C2
  val smmp_flush           = 0x5C3
  val smmp_stat_hit        = 0x5E0
  val smmp_stat_miss       = 0x5E1
  val smmp_stat_walk_loads = 0x5E2
  val smmp_stat_dom_switch = 0x5E3
  val smmp_stat_plb_flush  = 0x5E4
  val smmp_stat_fault      = 0x5E5

  // User custom R/W CSRs (writes gated in U-mode by smmp_ctl.USER_CFG == 1)
  val ummp_ctl             = 0x800
  val ummp_pdid            = 0x801
  val ummp_pmtb            = 0x802
  val ummp_flush           = 0x803

  // User custom R/O performance counters
  val ummp_stat_hit        = 0xCC0
  val ummp_stat_miss       = 0xCC1
  val ummp_stat_walk_loads = 0xCC2
  val ummp_stat_dom_switch = 0xCC3
  val ummp_stat_plb_flush  = 0xCC4
  val ummp_stat_fault      = 0xCC5

  // smmp_ctl bit layout
  val CTL_EN_BIT       = 0 // Enable MMP enforcement in U-mode
  val CTL_SUP_EN_BIT   = 1 // Also enforce in S-mode (S/M writable only)
  val CTL_EXEC_EN_BIT  = 2 // Also enforce on instruction fetches (IF)
  val CTL_USER_CFG_BIT = 3 // Allow U-mode mmp.switch / mmp.flush / ummp_* writes (S/M only)

  // Diagnostic fault codes latched into ctl[15:8]
  val FAULT_NONE  = 0
  val FAULT_LOAD  = 1
  val FAULT_STORE = 2
  val FAULT_EXEC  = 3
  val FAULT_PMTB  = 4
}

class PLBEntry extends Bundle {
  val valid = Bool()
  val pdid  = UInt(16.W)
  // Granularity:
  //   0 = 128B leaf (32 x 2-bit word perms in `perms`)
  //   1 = 4KiB uniform (perms(1,0))
  //   2 = 2MiB uniform (perms(1,0))
  //   3 = 1GiB uniform (perms(1,0))
  //   4 = 512GiB uniform (perms(1,0))
  val gran  = UInt(3.W)
  val tag   = UInt(41.W) // va(47, 7)
  val perms = UInt(64.W)

  def reset(): Unit = {
    valid := false.B
    pdid  := 0.U
    gran  := 0.U
    tag   := 0.U
    perms := 0.U
  }

  def matchesAddr(va: UInt): Bool = {
    val va_tag = va(47, 7)
    val match_512g = tag(40, 32) === va_tag(40, 32)
    val match_1g   = tag(31, 23) === va_tag(31, 23)
    val match_2m   = tag(22, 14) === va_tag(22, 14)
    val match_4k   = tag(13,  5) === va_tag(13,  5)
    val match_128b = tag( 4,  0) === va_tag( 4,  0)
    match_512g &&
      (gran >= 4.U || match_1g) &&
      (gran >= 3.U || match_2m) &&
      (gran >= 2.U || match_4k) &&
      (gran >= 1.U || match_128b)
  }
}

class MMPCheckReq(implicit p: Parameters) extends CoreBundle()(p) {
  val valid        = Bool()
  val addr         = UInt(xLen.W)
  val access_bytes = UInt(5.W)
  val is_read      = Bool()
  val is_write     = Bool()
  val is_exec      = Bool()
  val prv          = UInt(PRV.SZ.W)
}

class MMPCheckResp extends Bundle {
  val enforced   = Bool()
  val plb_hit    = Bool()
  val perm_ok    = Bool()
  val pmtb_valid = Bool()
}

class MMPWalkReq(implicit p: Parameters) extends CoreBundle()(p) {
  val addr = UInt(xLen.W)
}

class MMPCSRIO(implicit p: Parameters) extends CoreBundle()(p) {
  val ctl             = Output(UInt(xLen.W))
  val user_cfg        = Output(Bool())
  val pdid            = Output(UInt(xLen.W))
  val pmtb            = Output(UInt(xLen.W))
  val stat_hit        = Output(UInt(xLen.W))
  val stat_miss       = Output(UInt(xLen.W))
  val stat_walk_loads = Output(UInt(xLen.W))
  val stat_dom_switch = Output(UInt(xLen.W))
  val stat_plb_flush  = Output(UInt(xLen.W))
  val stat_fault      = Output(UInt(xLen.W))

  // Write port from CSRFile (WB stage)
  val wen         = Input(Bool())
  val waddr       = Input(UInt(CSR.ADDRSZ.W))
  val wdata       = Input(UInt(xLen.W))
  val w_from_user = Input(Bool())
}

class MMPUnitIO(implicit p: Parameters) extends CoreBundle()(p) {
  val csr       = new MMPCSRIO
  val if_req    = Input(new MMPCheckReq)
  val if_resp   = Output(new MMPCheckResp)
  val mem_req   = Input(new MMPCheckReq)
  val mem_resp  = Output(new MMPCheckResp)
  val walk_req  = Flipped(Valid(new MMPWalkReq))
  val busy      = Output(Bool())

  // Custom instruction commit ports (WB stage)
  val switch_en   = Input(Bool())
  val switch_pdid = Input(UInt(16.W))
  val switch_pmtb = Input(UInt(xLen.W))
  val flush_en    = Input(Bool())
  val flush_arg   = Input(UInt(xLen.W))
  val cur_pdid    = Output(UInt(16.W))
  val user_cfg    = Output(Bool())

  // Architectural commit signals (WB stage)
  val hit_inc      = Input(UInt(2.W))
  val fault_commit = Input(Valid(UInt(8.W)))

  // Physical D$ port for hardware Permissions Table Walker
  val dmem = new HellaCacheIO
}

class MMPUnit(implicit p: Parameters) extends CoreModule()(p) {
  require(xLen == 64, "MMPUnit requires RV64 (xLen == 64)")
  val nPLB = coreParams.nMMPPLBEntries
  require(isPow2(nPLB) && nPLB >= 4, s"nMMPPLBEntries must be a power of 2 >= 4, got $nPLB")

  val io = IO(new MMPUnitIO)

  // ---------------------------------------------------------------------------
  // Architectural state: PLB + control + PDID/PMTB + performance counters
  // ---------------------------------------------------------------------------
  val plb = Reg(Vec(nPLB, new PLBEntry))
  when (reset.asBool) {
    plb.foreach(_.reset())
  }

  val ctl_en       = RegInit(false.B)
  val ctl_sup_en   = RegInit(false.B)
  val ctl_exec_en  = RegInit(false.B)
  val ctl_user_cfg = RegInit(false.B)
  val fault_code   = RegInit(0.U(8.W))

  val cur_pdid  = RegInit(0.U(16.W))
  val cur_pmtb  = RegInit(0.U(xLen.W))
  val evict_ptr = RegInit(0.U(log2Ceil(nPLB).W))

  val stat_hit        = RegInit(0.U(xLen.W))
  val stat_miss       = RegInit(0.U(xLen.W))
  val stat_walk_loads = RegInit(0.U(xLen.W))
  val stat_dom_switch = RegInit(0.U(xLen.W))
  val stat_plb_flush  = RegInit(0.U(xLen.W))
  val stat_fault      = RegInit(0.U(xLen.W))

  io.cur_pdid := cur_pdid
  io.user_cfg := ctl_user_cfg

  // ---------------------------------------------------------------------------
  // Parallel 1-cycle combinational PLB lookup (MEM and optional IF ports)
  // ---------------------------------------------------------------------------
  def checkAccess(req: MMPCheckReq): MMPCheckResp = {
    val resp = Wire(new MMPCheckResp)
    val priv_enforced = ctl_en && (
      (req.prv === PRV.U.U) ||
      (ctl_sup_en && (req.prv === PRV.S.U))
    )
    val enforced = priv_enforced && (!req.is_exec || ctl_exec_en)

    val hitVec = VecInit(plb.map { e =>
      e.valid && (e.pdid === cur_pdid) && e.matchesAddr(req.addr)
    })
    val anyHit = hitVec.asUInt.orR

    val hitPerms = Mux1H(hitVec, plb.map(_.perms))
    val hitGran  = Mux1H(hitVec, plb.map(_.gran))

    val word0  = req.addr(6, 2)
    val word1  = Mux(word0 === 31.U, 31.U, word0 + 1.U)
    val leafP0 = (hitPerms >> (word0 << 1))(1, 0)
    val leafP1 = (hitPerms >> (word1 << 1))(1, 0)
    val p0     = Mux(hitGran === 0.U, leafP0, hitPerms(1, 0))
    val p1     = Mux(hitGran === 0.U, leafP1, hitPerms(1, 0))

    val check2 = req.access_bytes > 4.U
    // MMP 2-bit permission encoding: 00=None, 01=R, 10=RW, 11=RWX
    val rOk = (p0 =/= 0.U) && (!check2 || (p1 =/= 0.U))
    val wOk = (p0 >= 2.U)  && (!check2 || (p1 >= 2.U))
    val xOk = (p0 === 3.U)
    val permOk = (!req.is_read || rOk) && (!req.is_write || wOk) && (!req.is_exec || xOk)

    resp.enforced   := enforced
    resp.plb_hit    := anyHit
    resp.perm_ok    := anyHit && permOk
    resp.pmtb_valid := cur_pmtb =/= 0.U
    resp
  }

  io.if_resp  := checkAccess(io.if_req)
  io.mem_resp := checkAccess(io.mem_req)

  // ---------------------------------------------------------------------------
  // Physical DCache interface for compressed Permissions Table Walker
  // ---------------------------------------------------------------------------
  val dcIF = Module(new SimpleHellaCacheIF(replayDepth = 2))
  dcIF.io.cache <> io.dmem

  val s_idle :: s_walk_req :: s_walk_wait :: Nil = Enum(3)
  val state = RegInit(s_idle)
  val busy  = state =/= s_idle
  io.busy := busy

  val walk_va       = RegInit(0.U(xLen.W))
  val walk_level    = RegInit(0.U(3.W)) // 0=L0(512G), 1=L1(1G), 2=L2(2M), 3=L3(4K), 4=L4(128B leaf)
  val walk_tbl_base = RegInit(0.U(paddrBits.W))

  val walk_idx = MuxLookup(walk_level, 0.U(9.W))(Seq(
    0.U -> walk_va(47, 39),
    1.U -> walk_va(38, 30),
    2.U -> walk_va(29, 21),
    3.U -> walk_va(20, 12),
    4.U -> Cat(0.U(4.W), walk_va(11, 7))
  ))
  val walk_paddr = (walk_tbl_base + (walk_idx << 3).asUInt)(paddrBits - 1, 0)

  dcIF.io.requestor.req.valid := (state === s_walk_req)
  dcIF.io.requestor.req.bits.addr := walk_paddr
  dcIF.io.requestor.req.bits.tag := walk_level
  dcIF.io.requestor.req.bits.cmd := M_XRD
  dcIF.io.requestor.req.bits.size := 3.U // 8-byte doubleword
  dcIF.io.requestor.req.bits.signed := false.B
  dcIF.io.requestor.req.bits.dprv := PRV.M.U
  dcIF.io.requestor.req.bits.dv := false.B
  dcIF.io.requestor.req.bits.data := 0.U
  dcIF.io.requestor.req.bits.phys := true.B
  dcIF.io.requestor.req.bits.no_resp := false.B
  dcIF.io.requestor.req.bits.no_alloc := false.B
  dcIF.io.requestor.req.bits.no_xcpt := true.B
  dcIF.io.requestor.req.bits.mask := 0xFF.U(coreDataBytes.W)
  dcIF.io.requestor.req.bits.idx.foreach(_ := walk_paddr)
  dcIF.io.requestor.s1_kill := false.B
  dcIF.io.requestor.s2_kill := false.B
  dcIF.io.requestor.s1_data.data := 0.U
  dcIF.io.requestor.s1_data.mask := 0xFF.U(coreDataBytes.W)
  dcIF.io.requestor.keep_clock_enabled := busy || io.walk_req.valid
  dcIF.io.requestor.dcache_print_enable := false.B
  dcIF.io.requestor.dcache_monitor.valid := false.B
  dcIF.io.requestor.dcache_monitor.bits := 0.U.asTypeOf(dcIF.io.requestor.dcache_monitor.bits)
  dcIF.io.requestor.uncached_resp.foreach(_.ready := true.B)

  io.dmem.keep_clock_enabled := busy || io.walk_req.valid
  io.dmem.dcache_print_enable := false.B
  io.dmem.dcache_monitor.valid := false.B
  io.dmem.dcache_monitor.bits := 0.U.asTypeOf(io.dmem.dcache_monitor.bits)

  // ---------------------------------------------------------------------------
  // PLB Flush Helper
  // ---------------------------------------------------------------------------
  def doFlush(arg: UInt): Unit = {
    val flush_all  = arg === 0.U
    val flush_pdid = arg(63)
    val tgt_pdid   = arg(15, 0)
    for (i <- 0 until nPLB) {
      val hit_pdid = plb(i).pdid === tgt_pdid
      val hit_va   = (plb(i).pdid === cur_pdid) && plb(i).matchesAddr(arg)
      when (flush_all || Mux(flush_pdid, hit_pdid, hit_va)) {
        plb(i).valid := false.B
      }
    }
    stat_plb_flush := stat_plb_flush + 1.U
  }

  // ---------------------------------------------------------------------------
  // Architectural counter & fault updates from WB
  // ---------------------------------------------------------------------------
  when (io.hit_inc =/= 0.U) {
    stat_hit := stat_hit + io.hit_inc
  }
  when (io.fault_commit.valid) {
    stat_fault := stat_fault + 1.U
    fault_code := io.fault_commit.bits
  }

  // ---------------------------------------------------------------------------
  // CSR readback wiring
  // ---------------------------------------------------------------------------
  io.csr.ctl := Cat(
    0.U((xLen - 16).W),
    fault_code,
    0.U(4.W),
    ctl_user_cfg,
    ctl_exec_en,
    ctl_sup_en,
    ctl_en
  )
  io.csr.user_cfg        := ctl_user_cfg
  io.csr.pdid            := cur_pdid.pad(xLen)
  io.csr.pmtb            := cur_pmtb
  io.csr.stat_hit        := stat_hit
  io.csr.stat_miss       := stat_miss
  io.csr.stat_walk_loads := stat_walk_loads
  io.csr.stat_dom_switch := stat_dom_switch
  io.csr.stat_plb_flush  := stat_plb_flush
  io.csr.stat_fault      := stat_fault

  // ---------------------------------------------------------------------------
  // CSR & custom instruction writes (WB stage)
  // ---------------------------------------------------------------------------
  when (io.switch_en) {
    cur_pdid := io.switch_pdid
    cur_pmtb := io.switch_pmtb
    stat_dom_switch := stat_dom_switch + 1.U
  }
  when (io.flush_en) {
    doFlush(io.flush_arg)
  }

  when (io.csr.wen) {
    val addr = io.csr.waddr
    val wdata = io.csr.wdata
    val from_u = io.csr.w_from_user

    when (addr === MMPCSRs.smmp_ctl.U || (addr === MMPCSRs.ummp_ctl.U && (!from_u || ctl_user_cfg))) {
      ctl_en      := wdata(MMPCSRs.CTL_EN_BIT)
      ctl_exec_en := wdata(MMPCSRs.CTL_EXEC_EN_BIT)
      when (!from_u) {
        ctl_sup_en   := wdata(MMPCSRs.CTL_SUP_EN_BIT)
        ctl_user_cfg := wdata(MMPCSRs.CTL_USER_CFG_BIT)
      }
    }
    when (addr === MMPCSRs.smmp_pdid.U || (addr === MMPCSRs.ummp_pdid.U && (!from_u || ctl_user_cfg))) {
      cur_pdid := wdata(15, 0)
      stat_dom_switch := stat_dom_switch + 1.U
    }
    when (addr === MMPCSRs.smmp_pmtb.U || (addr === MMPCSRs.ummp_pmtb.U && (!from_u || ctl_user_cfg))) {
      cur_pmtb := wdata
    }
    when (addr === MMPCSRs.smmp_flush.U || (addr === MMPCSRs.ummp_flush.U && (!from_u || ctl_user_cfg))) {
      doFlush(wdata)
    }
    when (!from_u) {
      when (addr === MMPCSRs.smmp_stat_hit.U)        { stat_hit        := wdata }
      when (addr === MMPCSRs.smmp_stat_miss.U)       { stat_miss       := wdata }
      when (addr === MMPCSRs.smmp_stat_walk_loads.U) { stat_walk_loads := wdata }
      when (addr === MMPCSRs.smmp_stat_dom_switch.U) { stat_dom_switch := wdata }
      when (addr === MMPCSRs.smmp_stat_plb_flush.U)  { stat_plb_flush  := wdata }
      when (addr === MMPCSRs.smmp_stat_fault.U)      { stat_fault      := wdata }
    }
  }

  // ---------------------------------------------------------------------------
  // Permissions Table Walker FSM
  // ---------------------------------------------------------------------------
  val invalidVec  = VecInit(plb.map(!_.valid))
  val hasInvalid  = invalidVec.asUInt.orR
  val victimIdx   = Mux(hasInvalid, PriorityEncoder(invalidVec.asUInt), evict_ptr)

  switch (state) {
    is (s_idle) {
      when (io.walk_req.valid && cur_pmtb =/= 0.U) {
        walk_va       := io.walk_req.bits.addr
        walk_level    := 0.U
        walk_tbl_base := cur_pmtb(paddrBits - 1, 0)
        stat_miss     := stat_miss + 1.U
        state         := s_walk_req
      }
    }
    is (s_walk_req) {
      when (dcIF.io.requestor.req.fire) {
        stat_walk_loads := stat_walk_loads + 1.U
        state := s_walk_wait
      }
    }
    is (s_walk_wait) {
      when (dcIF.io.requestor.resp.valid) {
        val data = dcIF.io.requestor.resp.bits.data(63, 0)
        when (walk_level === 4.U) {
          // Leaf 128B block: 32 x 2-bit word permissions
          plb(victimIdx).valid := true.B
          plb(victimIdx).pdid  := cur_pdid
          plb(victimIdx).gran  := 0.U
          plb(victimIdx).tag   := walk_va(47, 7)
          plb(victimIdx).perms := data
          when (!hasInvalid) { evict_ptr := evict_ptr + 1.U }
          state := s_idle
        }.otherwise {
          val etype = data(1, 0)
          when (etype === 1.U) {
            // Pointer to next level table
            walk_tbl_base := Mux(walk_level === 3.U,
              Cat(data(paddrBits - 1, 8), 0.U(8.W)),
              Cat(data(paddrBits - 1, 12), 0.U(12.W)))
            walk_level := walk_level + 1.U
            state := s_walk_req
          }.otherwise {
            // Compressed uniform block (etype == 0) or invalid entry (etype >= 2 -> None)
            val uperm = Mux(etype === 0.U, data(3, 2), 0.U(2.W))
            val gran  = (4.U - walk_level)(2, 0)
            plb(victimIdx).valid := true.B
            plb(victimIdx).pdid  := cur_pdid
            plb(victimIdx).gran  := gran
            plb(victimIdx).tag   := walk_va(47, 7)
            plb(victimIdx).perms := uperm.pad(64)
            when (!hasInvalid) { evict_ptr := evict_ptr + 1.U }
            state := s_idle
          }
        }
      }
    }
  }
}
