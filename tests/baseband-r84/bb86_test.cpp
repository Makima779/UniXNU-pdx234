#include "head_stubs.inc"
#include "PdxBridge76.h"
static Bridge76 br76;
#include "voice86_cmd.inc"
#include <initializer_list>
static bool check(unsigned bits,unsigned msg,std::initializer_list<uint8_t> b){
    return voice86(bits,msg,b.begin(),(unsigned)b.size());
}
int main(){
    char out[512];
    assert(!mask86());
    cbq_server_new(&br76.b,18,1,1,10);
    cbq_server_new(&br76.b,18,257,1,11);
    cbq_server_new(&br76.b,33,513,1,12);
    cmd86("voice86",out,sizeof out);assert(strstr(out,"ims=3/0 imsa=4/0 pdc=0/0"));
    cmd86("voice86 0xf",out,sizeof out);assert(mask86()==15);
    cmd86("voice86 10",out,sizeof out);assert(mask86()==15);
    cmd86("voice86 0",out,sizeof out);assert(!mask86());
    assert(check(1,41,{1,2,0,1,'#'})&&check(1,42,{1,1,0,2}));
    assert(!check(1,41,{1,2,0,1,'X'}));
    assert(check(1,49,{1,1,0,4,16,1,0,3})&&!check(1,49,{1,1,0,4}));
    assert(check(1,49,{1,1,0,3})&&!check(1,49,{1,1,0,6}));
    assert(check(2,52,{})&&check(2,53,{1,1,0,7})&&check(2,54,{})&&check(2,55,{}));
    assert(check(2,56,{1,1,0,3,16,1,0,1})&&!check(2,56,{1,1,0,7}));
    assert(check(8,51,{1,2,0,3,1,18,2,0,'+','1'}));
    assert(!check(7,51,{1,2,0,1,15})&&check(8,51,{1,2,0,1,15}));
    assert(!check(8,51,{1,2,0,3,1})&&!check(8,51,{1,2,0,1,15,1,2,0,1,15}));
    assert(check(8,57,{1,13,0,7,'0','0','0','0','1','1','1','1','1','1','1','1'}));
    assert(!check(4,57,{1,13,0,7,'0','0','0','0','1','1','1','1','1','1','1','1'}));
    assert(check(4,58,{1,3,0,1,1,0})&&check(4,59,{1,4,0,3,2,0,0})&&check(4,60,{}));
    assert(!check(4,58,{1,3,0,3,1,0})&&!check(4,59,{1,3,0,2,2,0}));
    for(unsigned i=0;i<16;i++){
        assert(!check(i,32,{1,1,0,'0',16,1,0,9}));
        assert(!check(i,48,{1,1,0,3})&&!check(i,50,{}));
    }
    for(unsigned i=0;i<100000;i++){
        unsigned n=rand()%270,m=40+rand()%22;
        std::vector<uint8_t> b(n);
        for(auto &x:b)x=(uint8_t)rand();
        if(n>=3&&i%2){b[0]=1;b[1]=(uint8_t)(n-3);b[2]=0;}
        assert(!voice86(0,m,b.data(),n));
        if(voice86(15,m,b.data(),n))assert(m!=48&&m!=50&&n<=256);
    }
    for(unsigned i=0;i<60;i++)deny85(3,i,nullptr,0);
    uint8_t tag[]={1,1,0,123};
    deny85(9,58,tag,4);
    assert(gDeny85N==49&&!gDeny85[48].v[0]);
    cmd86("voice86",out,sizeof out);assert(strstr(out,"m=3a")&&!strstr(out,"=7b"));
    puts("PASS voice86 IDL, mask, privacy, fuzz 100000");
}
