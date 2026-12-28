"""Run the actual relocated SD binaries in an isolated ARM QEMU virt machine."""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from teacher_q31 import BOOT, BOXES, ROOT, cases, roi_cases, check_bytes, reference

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dump_symbols as dbg
import build_z62s as builder

HARNESS = r"""
#include "z62s_protocol.h"
#include "v35_sla_model_data.h"
typedef unsigned U;
_Static_assert((AF_V36_ROI_BYTES + Z62S_CHUNK_DATA_MAX - 1) / Z62S_CHUNK_DATA_MAX == 29, "ROI chunks");
_Static_assert(AF_V35_SPLIT_LAYER == 10 && AF_V35_H3_BYTES == 5184, "V36");
_Static_assert((AF_V35_H3_BYTES + Z62S_CHUNK_DATA_MAX - 1) / Z62S_CHUNK_DATA_MAX == 22, "IPC chunks");
__asm__(".arm\n.global _start\n_start: ldr sp, =0x41000000\nbl main\nb .");
static U host(U op, void *arg) {
    register U a asm("r0") = op;
    register void *b asm("r1") = arg;
    asm volatile("svc 0x123456" : "+r"(a) : "r"(b) : "memory");
    return a;
}
static U counter(void) {
    U lo,hi;
    asm volatile("isb; mrrc p15, 0, %0, %1, c14":"=r"(lo),"=r"(hi)::"memory");
    return lo;
}
static U result[7];
static void receive(U cls, U op, U len, const void *buf) {
    for (U i=0;i<7;i++) result[i]=((const U*)buf)[i];
}
static U fd;
static void save(void *ptr,U size) {
    U args[3]={fd,(U)ptr,size};
    host(5,args);
}
void main(void) {
    U args[3]={(U)"out.bin",5,7};
    fd=host(1,args);
    U freq;
    asm volatile("mrc p15,0,%0,c14,c0,0":"=r"(freq));
    save(&freq,4);
    const unsigned char *input=(void*)0x43000000;
    z62s_worker_fn worker=(z62s_worker_fn)(Z62S_SLA_MOD_BASE|1);
    /* Previous v3 worker left its expansion tag in scratch. */
    *(volatile U*)0xc4c50008=Z62S_MAGIC;
    for(U i=0;i<CASES;i++) {
        U roi=i>=5, size=roi?AF_V36_ROI_BYTES:AF_V35_H3_BYTES;
        if(roi) for(U j=0;j<41472;j++) ((volatile unsigned char*)FOCUS)[j]=input[j];
        U start=counter();
        if(roi) {
            void (*crop)(U,U)=(void*)CROP;
            const U *box=(const U*)(input+41472);
            crop(box[0],box[1]);
        } else if(i) {
            void (*front)(const void*,U,U)=(void*)ENTRY;
            for(U l=0;l<AF_V35_SPLIT_LAYER;l++) front(input,l,l+1);
        }
        U elapsed=counter()-start;
        save(&elapsed,4);
        unsigned char *h3=roi?(void*)BGR:i?(void*)OUTPUT:(void*)input;
        save(h3,size);
        input+=roi?41480:i?41472:AF_V35_H3_BYTES;
        struct z62s_ai_chunk chunk;
        chunk.seq=i+7;
        for(U off=0;off<size;off+=Z62S_CHUNK_DATA_MAX) {
            chunk.offset=off;
            U left=size-off;
            chunk.len=left<Z62S_CHUNK_DATA_MAX?left:Z62S_CHUNK_DATA_MAX;
            for(U j=0;j<chunk.len;j++) chunk.data[j]=h3[off+j];
            worker(Z62S_OP_AI_CHUNK,(void*)&chunk,receive);
        }
        U mode=i==0?1:i>3?3:i;
        struct z62s_ai_submit req={i+7,mode,i?81000:-1000000,
            !i?-1000000:mode==3&&!roi?-39322:16384,
            !i?-1000000:mode==3?0:-16384,0,0,1,!i?45:roi?72:mode==3?25:45,
            !i?2:roi?16:mode==3?11:10};
        start=counter();
        worker(Z62S_OP_AI_SUBMIT,(void*)&req,receive);
        elapsed=counter()-start;
        save(&elapsed,4);
        save(result,28);
        U p3=0xc4c50000+64+AF_V36_ROI_BYTES+AF_V35_ARENA_BYTES;
        save((void*)p3,roi?81:1944);
        if(!roi) save((void*)(p3+1984),486);
    }
    host(2,&fd);
    host(0x18,(void*)0x20026);
}
"""


def run(td):
    dbg.build(dbg._default_src())
    builder.verify_thumb(dbg.ELF)
    syms = dbg.symbols()
    base = 0x42000000
    app = (ROOT / "dist/precapture/Z62APP.BIN").read_bytes()
    assert dbg.bm.from_elf(dbg.ELF.read_bytes())[0] == app
    size, = struct.unpack_from("<I", app, 16)
    image = bytearray(app[64:64+size])
    for off, in struct.iter_unpack("<I", app[64+size:]):
        ptr, = struct.unpack_from("<I", image, off)
        struct.pack_into("<I", image, off, base+ptr)
    (td/"app.bin").write_bytes(image)
    sla = (ROOT / "dist/precapture/Z62SLA.BIN").read_bytes()[32:]
    assert len(sla)+32 <= 196608
    assert sla == builder.compile_flat(builder.find_zig(), builder.HERE/"z62s_ai_worker.c",
                                       builder.Z62S_SLA_MOD_BASE, "z62s_worker_msg")
    (td/"sla.bin").write_bytes(sla)
    samples = list(cases())
    crops = list(roi_cases())
    (td/"inputs.bin").write_bytes(BOOT+b"".join(f for _,_,_,f in samples)+
        b"".join(f+struct.pack("<4H",*box) for _,f,box,_ in crops))
    samples.extend((label,3,0,crop) for label,_,_,crop in crops)
    (td/"run.c").write_text(HARNESS)
    subprocess.run([builder.find_zig(),"cc","-target","arm-freestanding-eabi","-mcpu=cortex_a15",
                    "-mfloat-abi=soft","-marm","-O2","-ffreestanding","-c",
                    "-I",str(builder.HERE),"-DENTRY="+str((base+syms["v35_mas_front_run_slice"])|1),
                    "-DCASES="+str(1+len(samples)),"-DFOCUS="+str(base+syms["af_planes"]),"-DCROP="+str((base+syms["extract_roi_crop"])|1),
                    "-DBGR="+str(base+syms["af_roi_bgr"]),"-DOUTPUT="+str(base+syms["v35_front_h3"]),"run.c","-o","run.o"],cwd=td,check=True)
    subprocess.run([builder.find_zig(),"ld.lld","-Ttext=0x40100000","run.o","-o","run.elf"],cwd=td,check=True)
    qemu = sorted(ROOT.glob("dist/qemu-*/bin/qemu-system-arm.exe"))[-1]
    cmd = [qemu,"-M","virt","-cpu","cortex-a15","-m","2200M","-nodefaults","-display","none",
           "-icount","shift=0,sleep=off","-semihosting","-device","loader,file=run.elf,cpu-num=0"]
    for name,addr in (("app",base),("sla",0xc4c10000),("inputs",0x43000000)):
        cmd += ["-device",f"loader,file={name}.bin,addr={addr},force-raw=on"]
    subprocess.run(cmd,check=True,cwd=td,timeout=20)
    assert (td/"out.bin").stat().st_size == 4+5*(4+len(BOOT)+4+28+2430)+len(crops)*(4+6912+4+28+81)
    with (td/"out.bin").open("rb") as f:
        def word():
            return int.from_bytes(f.read(4),"little")
        freq = word()
        # shift=0 gives 1 ns per guest instruction. Round up by one timer tick.
        assert freq and 10**9 % freq == 0
        print("CNTFRQ",freq,"MAS/SLA instruction upper bounds")
        for ticket,(idx,_,ev,frame) in enumerate([("boot",0,0,None)]+samples,7):
            h3,heads,gate=reference(frame)
            mas = (word()+1)*10**9//freq
            actual_h3 = f.read(len(h3))
            back = (word()+1)*10**9//freq
            seq,status,a,b,g,_,_=struct.unpack("<IIIIiII",f.read(28))
            print(idx,ev,mas,back,seq,status,(a&65535,a>>16,b&65535,b>>16),g)
            check_bytes(actual_h3,h3)
            check_bytes(f.read(len(heads)),heads)
            assert seq==ticket and g==gate
            box = BOXES[ticket-7]
            assert status == (5 if box else 4)
            assert (a&65535,a>>16,b&65535,b>>16) == (box or (0,0,0,0))
            assert mas < 4_000_000 and back < (3_000_000 if len(h3)==6912 else 15_000_000)
            print("max_diff=0")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d:
        run(Path(d))

