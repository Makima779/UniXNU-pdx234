#pragma once
// c60/c61 wire contract. Only validated, read-only ISD-R replies from this boot.
// The modem worker owns the staging area until it publishes ready.
// CommCenter 24A446 list-only selectors. No identifier, client data or arbitrary APDU.
static const uint8_t list83[2][15]={
    {0xbf,0x2d,12,0x5c,10,0x5a,0x9f,0x70,0x90,0x91,0x95,0xb7,0x99,0xc0,0xe1},
    {0xbf,0x2d,12,0x5c,10,0x5a,0x9f,0x70,0x90,0x91,0x95,0xb7,0x99,0xff,0x25}
};
struct Tape77 {
    unsigned match83[2],other83;
    unsigned early,seen,types,other,wrong,success,has21,ready,len[5],caps,served,rejected;
    unsigned sizes80[7];
    uint8_t der[5][2048];
    bool save(unsigned i,const uint8_t *p,unsigned n){
        if(i>=5||n<3||n>2048||p[0]!=0xbf||p[1]!=(i==0?0x3e:i==1?0x20:0x2d))return false;
        unsigned h=3,z=p[2];
        if(z==129&&n>=4){z=p[3];h++;if(z<128)return false;}
        else if(z==130&&n>=5){z=256*p[3]+p[4];h+=2;if(z<256)return false;}
        else if(z>=128)return false;
        if(n!=h+z)return false;
        if(!i){
            if(z!=18||p[3]!=90||p[4]!=16)return false;
            for(unsigned k=5;k<n;k++)if(p[k]>153||(p[k]&15)>9)return false;
        }
        memcpy(der[i],p,n);len[i]=n;return true;
    }
    uint8_t usim90[32];unsigned aidLen90;
    // First observed physical application and current physical application.
    // Never copy an AID, any PIN value, or any identifier into diagnostics.
    struct State92 {unsigned primary,secondary,kind,state,pin,upin,usim,eligible,apps;};
    State92 first92,latest92;
    unsigned seen92;
    uint8_t secUsim132[32];unsigned secAidLen132;
    struct SecState132 {unsigned kind,state,pin,upin,usim,eligible,apps,appIdx;};
    SecState132 sec132;
    unsigned gwSecReady132,gwSecPhysical132;
    unsigned gwReady90,gwPhysical90,converted90,indMask90;
    unsigned extOK,extStage,gwCount,oneXCount,slots,apps[2],states[2],arrays;
    // Extended Card Status: counted GW and 1X indices, then counted card records.
    // Never copy AIDs, PIN counters or identifier payloads to diagnostics.
    bool extended82(const uint8_t *v,unsigned l){
        State92 obs={};
        SecState132 secObs={};
        unsigned i=0,gw=0xffff,gwSec=0xffff,readyApp=0,readySecApp=0,aid=0,az=0,secAid=0,secAz=0;
        for(unsigned g=0;g<2;g++){
            extStage=g+1;
            if(i>=l)return false;
            unsigned count=v[i++];
            if(g)oneXCount=count;else gwCount=count;
            if(count>8 || count>(l-i)/2)return false;
            if(!g&&count){
                gw=cbq_rd16(v+i);
                obs.primary=gw==0xffff?1:gw==0?2:3;
                if(count>=2){
                    gwSec=cbq_rd16(v+i+2);
                    obs.secondary=gwSec==0xffff?1:2;
                }
            }
            i+=2*count;
        }
        extStage=3;
        if(i>=l || (slots=v[i++])!=2)return false;
        for(unsigned j=0;j<2;j++){
            extStage=4+2*j;
            if(l-i<6)return false;
            if(!j)obs.upin=v[i+1];
            else secObs.upin=v[i+1];
            states[j]=v[i];apps[j]=v[i+5];i+=6;
            if(states[j]>3 || apps[j]>16)return false;
            extStage++;
            for(unsigned k=0;k<apps[j];k++){
                if(l-i<14 || v[i+6]>l-i-14)return false;
                if(!j&&(v[i]==1||v[i]==2)&&v[i+1]==7)readyApp=1;
                if(j==1&&(v[i]==1||v[i]==2)&&v[i+1]==7)readySecApp=1;
                const uint8_t usim[]={0xa0,0,0,0,0x87,0x10,2};
                if(!j&&k==0){
                    obs.kind=v[i];obs.state=v[i+1];obs.pin=v[i+8+v[i+6]];obs.apps=apps[j];
                    obs.usim=v[i]==2&&v[i+6]>=7&&v[i+6]<=32&&!memcmp(v+i+7,usim,7);
                    bool unlocked=(obs.pin==0||obs.pin==2||obs.pin==3)&&(obs.upin==0||obs.upin==2||obs.upin==3);
                    obs.eligible=states[0]==1&&obs.apps==1&&obs.usim&&unlocked&&(obs.state==1||obs.state==7);
                }
                if(!j&&!k&&obs.eligible){
                    aid=i+7;az=v[i+6];
                }
                if(j==1&&!secObs.usim&&v[i]==2&&v[i+6]>=7&&v[i+6]<=32&&!memcmp(v+i+7,usim,7)){
                    secObs.kind=v[i];secObs.state=v[i+1];secObs.pin=v[i+8+v[i+6]];
                    secObs.apps=apps[j];secObs.usim=1;secObs.appIdx=k;
                    // Allow PIN1 enabled-not-verified (1) so GW_SECONDARY can attach and prompt UI PIN unlock.
                    const bool pinOk=(secObs.pin<=3u)&&(secObs.upin<=3u);
                    secObs.eligible=states[1]==1&&secObs.apps>=1&&secObs.usim&&pinOk&&
                        (secObs.state==1||secObs.state==2||secObs.state==7);
                    if(secObs.eligible){secAid=i+7;secAz=v[i+6];}
                }
                i+=14+v[i+6];
            }
        }
        extStage=8;
        if(i!=l)return false;
        if(az>sizeof usim90 || secAz>sizeof secUsim132)return false;
        if(!seen92++)first92=obs;latest92=obs;
        memset(usim90,0,sizeof usim90);aidLen90=az;if(az)memcpy(usim90,v+aid,az);
        gwReady90=readyApp;gwPhysical90=gw<apps[0];
        sec132=secObs;
        memset(secUsim132,0,sizeof secUsim132);secAidLen132=secAz;if(secAz)memcpy(secUsim132,v+secAid,secAz);
        gwSecReady132=readySecApp;
        gwSecPhysical132=(gwSec!=0xffffu&&apps[1]>0u)&&
            (((gwSec>>8)==1u&&(gwSec&0xffu)<apps[1])||(gwSec>=apps[0]&&gwSec<apps[0]+apps[1]));
        extStage=9;return true;
    }
    unsigned card(uint8_t *p,unsigned n,unsigned room){
        if(n<13||p[4]!=11||cbq_rd16(p+11)!=n-13)return n;
        bool resp=p[6]==2&&cbq_rd16(p+9)==47,ok=false,found=false;
        if(!resp&&!(p[6]==4&&cbq_rd16(p+9)==50))return n;
        ++seen;if(!ready)++early;
        unsigned pos=0;bool ext=false;unsigned mask=0;
        // Native status-change has 12/14; 13 may itself be a validity array.
        // Convert only an unambiguous response-shaped pair with a valid extended record.
        if(!shape90(p+13,n-13))return n;
        if(!resp){
            unsigned e=0,a=0;indMask90=0;
            for(unsigned i=13;i<n;i+=3+cbq_rd16(p+i+1)){
                if(p[i]<32)indMask90|=1u<<p[i];
                if(p[i]==19)e=i;
                if(p[i]==23)a=i;
            }
            if(e&&a&&!(indMask90&((1u<<18)|(1u<<20)))&&cbq_rd16(p+a+1)>2&&p[a+3]==2&&extended82(p+e+3,cbq_rd16(p+e+1))){
                p[e]=18;p[a]=20;++converted90;
            }
        }
        for(unsigned i=13;i<n;){
            if(n-i<3)return n;
            unsigned l=cbq_rd16(p+i+1);if(l>n-i-3)return n;
            if(p[i]>=19&&p[i]<=25)sizes80[p[i]-19]=l;
            if(p[i]<32)types|=1u<<p[i];else if(p[i]<64)other|=1u<<(p[i]-32);
            if(p[i]==2){
                if(!resp||ok||l!=4||cbq_rd16(p+i+3)||cbq_rd16(p+i+5))return n;
                ok=true;
            }
            if(p[i]==16&&l)found=true;
            if(!resp&&p[i]==18){if(!extended82(p+i+3,l))return n;ext=true;}
            if(resp && p[i]>=19 && p[i]<=25){
                unsigned bit=1u<<(p[i]-19);
                if(mask&bit)return n;
                mask|=bit;
                if(p[i]==19){if(!extended82(p+i+3,l))return n;ext=true;}
                else if(l && p[i+3]==2)arrays|=bit;
            }
            if(p[i]==33){if(pos||l!=2){wrong++;return n;}pos=i;}
            i+=l+3;
        }
        if(ok)++success; if(pos)++has21;
        if(ext && (!resp||ok)){++extOK;found=true;}
        if(!ready||!found||(resp&&!ok))return n;
        if(!pos){
            if(n+5>room)return n;
            pos=n;n+=5;p[pos]=33;cbq_wr16(p+pos+1,2);cbq_wr16(p+1,n-1);cbq_wr16(p+11,n-13);
        }
        p[pos+3]=0;p[pos+4]=2;++caps;return n;
    }
    // No APDU is accepted from the host.
    int request(const uint8_t *q,unsigned n){
        if(!ready||n<21||q[13]!=1||!cbq_rd16(q+7))return -1;
        unsigned m=cbq_rd16(q+9);
        if(m==0x1004&&n==21&&cbq_rd16(q+14)==5&&q[20]==2)return 0;
        if(m!=0x1002||n<33||cbq_rd16(q+14)!=6||q[21]!=2||q[22]!=16||
           cbq_rd16(q+23)!=n-25||q[25]!=1||cbq_rd16(q+26)!=1||cbq_rd16(q+28))return -1;
        const uint8_t info[]={191,32,0},profiles[]={191,45,6,92,4,159,112,145,146};
        if(q[16]==4&&n==33&&!memcmp(q+30,info,3))return 1;
        if(q[16]==13&&n==39&&!memcmp(q+30,profiles,9))return 2;
        if(q[16]==13&&n==45){
            for(unsigned j=0;j<2;j++)if(!memcmp(q+30,list83[j],15)){
                ++match83[j];return len[3+j]?int(3+j):-1;
            }
            ++other83;
        }
        return -1;
    }
    uint8_t tlvs[1536];
};

