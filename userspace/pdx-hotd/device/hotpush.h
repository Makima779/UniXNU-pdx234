#pragma once
// HOTPUSH replaces one file in a fixed set of directories, keeping the first original as <file>.orig. HOTREVERT puts it back.
// .hotpush in the service's own store remembers what was pushed, so a file the kernel restored at boot is recognised as the
// new original and a file that did not exist before is removed again. Its two hashes (current, previous) cover a crash between
// writing the record and the rename.
#include "hotload.h"
#include "macho.h"
enum { HOT_MAX=128 };
typedef struct { char path[PATH_TEXT],sha[65],before[65],cdhash[41]; int orig; } HotEntry;
static pthread_mutex_t hot_mu=PTHREAD_MUTEX_INITIALIZER;

static unsigned hot_load(HotEntry *e) {
    int fd=openat(store_fd,".hotpush",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    FILE *f=fd>=0 ? fdopen(fd,"r") : NULL;
    if(!f) { if(fd>=0) close(fd); return 0; }
    char line[PATH_TEXT+256]; unsigned n=0;
    while(n<HOT_MAX && fgets(line,sizeof line,f)) {
        HotEntry *p=e+n; int at=0; char clean[PATH_TEXT];
        line[strcspn(line,"\n")]=0;
        if(sscanf(line,"%1d %64s %64s %40s %n",&p->orig,p->sha,p->before,p->cdhash,&at)!=4 || !at) continue;
        if(!path_clean(line+at,clean) || strcmp(clean,line+at) || !path_under(clean,hot_roots,0)) continue;
        strcpy(p->path,clean); n++;
        if(p->cdhash[0]=='-') p->cdhash[0]=0;
    }
    fclose(f);
    return n;
}
static int hot_save(const HotEntry *e,unsigned n) {
    int fd=openat(store_fd,".hotpush.new",O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600);
    FILE *f=fd>=0 ? fdopen(fd,"w") : NULL;
    if(!f) { if(fd>=0) close(fd); return 0; }
    for(unsigned i=0;i<n;i++) fprintf(f,"%d %s %s %s %s\n",e[i].orig,e[i].sha,e[i].before,e[i].cdhash[0] ? e[i].cdhash : "-",e[i].path);
    int ok=!fflush(f) && !fsync(fileno(f));
    if(fclose(f)) ok=0;
    return ok && !renameat(store_fd,".hotpush.new",store_fd,".hotpush") && !fsync(store_fd);
}
static HotEntry *hot_find(HotEntry *e,unsigned n,const char *path) {
    for(unsigned i=0;i<n;i++) if(!strcmp(e[i].path,path)) return e+i;
    return NULL;
}
static int hot_shared(const HotEntry *e,unsigned n,const HotEntry *own,const char *cdhash) {
    for(unsigned i=0;i<n;i++) if(e+i!=own && !strcmp(e[i].cdhash,cdhash)) return 1;
    return 0;
}
static int hot_target(const char *path) {
    const char *leaf=strrchr(path,'/')+1; size_t n=strlen(leaf);
    return path_under(path,hot_roots,0) && path_writable(path) && strncmp(leaf,".hot",4) && (n<5 || strcmp(leaf+n-5,".orig")) && n<=240;
}
// Where the kernel's union mounts show the file.
static void hot_seen(char *dst,const char *path) {
    if(!strncmp(path,HOT_LIB,strlen(HOT_LIB))) snprintf(dst,PATH_TEXT,"/usr/lib/%s",path+strlen(HOT_LIB));
    else if(!strncmp(path,HOT_BIN,strlen(HOT_BIN))) snprintf(dst,PATH_TEXT,"/usr/libexec/%s",path+strlen(HOT_BIN));
    else snprintf(dst,PATH_TEXT,"%s",path);
}
// The union mounts keep answering with the vnode of a replaced or removed file until the kernel is told to forget the name.
// Then the name must lead to the file now at its place (the overlay passes the file number through), or no longer to the old one.
typedef struct { char path[PATH_TEXT]; int error,ok; } HotSeen;
static void hot_refresh(HotSeen *v,int dir,const char *leaf,const char *path,uint64_t old) {
    char full[PATH_TEXT+PATH_MAX]; struct stat now,st;
    hot_seen(v->path,path);
    int overlay=strcmp(v->path,path)!=0,there=!fstatat(dir,leaf,&now,AT_SYMLINK_NOFOLLOW);
#ifndef __APPLE__
    overlay=0; strcpy(v->path,path); // the test tree has no overlay mount
#endif
    snprintf(full,sizeof full,"%s%s",lab_root,v->path);
    v->error=0; v->ok=0;
    for(int i=0;i<3 && !v->ok;i++) { // again only if a lookup that had already started put the old name back
        if(overlay && (v->error=hotload_command("flush:",v->path))) break;
        int seen=!lstat(full,&st);
        v->ok=there ? seen && st.st_ino==now.st_ino && st.st_size==now.st_size : !seen || (uint64_t)st.st_ino!=old;
    }
}
static void hot_seen_json(Out *o,const HotSeen *v) {
    putf(o,",\"visible\":"); put_str(o,v->path);
    putf(o,",\"visible_ok\":%s,\"flush_errno\":%d",v->ok ? "true" : "false",v->error);
}
// SHA-256 of a regular file as text; 0 not there, -1 something else is in the way.
static int hot_digest(int dir,const char *leaf,void *buf,char hex[65],struct stat *st) {
    unsigned char h[32];
    int fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0) return errno==ENOENT ? 0 : -1;
    int ok=!fstat(fd,st) && S_ISREG(st->st_mode) && sha_fd(fd,buf,CHUNK,h);
    close(fd);
    if(!ok) return -1;
    hex_text(hex,h,32);
    return 1;
}
// Keep a second name of the current file as the original. The target itself never disappears.
static int hot_keep(int dir,const char *leaf,const char *orig,int replace) {
    char tmp[32];
    if(!replace && !linkat(dir,leaf,dir,orig,0)) return 0;
    if(!replace && errno==EEXIST) return 0;
    int fd=temp_at(dir,tmp);
    if(fd<0) return errno;
    int from=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_CLOEXEC),e=0; struct stat st;
    unsigned char *buf=malloc(65536);
    if(from<0 || !buf || fstat(from,&st)) e=EIO;
    for(ssize_t k=1;!e && k>0;) {
        k=read(from,buf,65536);
        if(k<0) { if(errno==EINTR) { k=1; continue; } e=errno; }
        for(ssize_t at=0;!e && at<k;) {
            ssize_t w=write(fd,buf+at,(size_t)(k-at));
            if(w>0) at+=w; else if(w<0 && errno==EINTR) continue; else e=w ? errno : ENOSPC;
        }
    }
    if(!e && ((fchown(fd,st.st_uid,st.st_gid) && errno!=EPERM) || fchmod(fd,st.st_mode&0777) || fsync(fd))) e=errno;
    free(buf); close(fd); if(from>=0) close(from);
    if(!e && renameat(dir,tmp,dir,orig)) e=errno;
    if(e) unlinkat(dir,tmp,0);
    return e;
}
typedef struct { unsigned char want[32]; unsigned mode; int has_mode,force,register_it; } HotOptions;
static const char *hot_publish(Conn *s,Upload *u,const char *path,const HotOptions *h,HotEntry *e,Out *o) {
    char now_sha[65]="",new_sha[65],orig[272],cd[41]="",old_cd[41]=""; struct stat st={0}; HotSeen seen; unsigned char raw[20];
    hex_text(new_sha,u->sha,32);
    snprintf(orig,sizeof orig,"%s.orig",u->leaf);
    const char *sign=macho_cdhash(u->fd,lseek(u->fd,0,SEEK_END),raw);
    if(!sign) hex_text(cd,raw,20);
    else if(strcmp(sign,"not-macho") && !h->force) return sign; // a damaged or unsigned program can never run
    int there=hot_digest(u->dir,u->leaf,s->data,now_sha,&st);
    if(there<0) return "not-a-regular-file";
    unsigned n=hot_load(e);
    HotEntry *p=hot_find(e,n,path);
    if(!p) {
        if(n==HOT_MAX) return "too-many-overlays";
        p=e+n; memset(p,0,sizeof *p); strcpy(p->path,path); strcpy(p->sha,"-"); strcpy(p->before,"-");
    }
    int known=p<e+n,ours=known && (!strcmp(p->sha,now_sha) || !strcmp(p->before,now_sha)),same=there && !strcmp(now_sha,new_sha);
    const char *bad=upload_finish(u,there ? &st : NULL,h->has_mode,h->mode);
    if(bad) return bad;
    // The kernel must know the hash before the name can lead to the new file.
    int reg=ENOENT; const char *reason=cd[0] ? "not_requested" : sign;
    if(cd[0] && h->register_it) {
        reg=hotload_command("add:",cd);
        if(reg) reason=hotload_why(reg);
        if(reg && reg!=ENOENT && !h->force) return reg==ENOSPC ? "cdhash-slots-full" : "cdhash-register-failed";
    }
    int first=there && !ours && !(same && !known);
    if(first) {
        int k=hot_keep(u->dir,u->leaf,orig,known);
        if(k) { if(!reg && !hot_shared(e,n,NULL,cd)) hotload_command("del:",cd); return why(k); }
        p->orig=1;
    }
    int track=!(same && !known);
    if(track) {
        strcpy(old_cd,p->cdhash);
        if(there) strcpy(p->before,now_sha);
        strcpy(p->sha,new_sha); strcpy(p->cdhash,cd);
        if(!known) n++;
        if(!hot_save(e,n)) return "record-failed";
    }
    if(renameat(u->dir,u->tmp,u->dir,u->leaf)) return why(errno);
    close(u->fd); u->fd=-1;
    fsync(u->dir);
    if(track && old_cd[0] && strcmp(old_cd,cd) && !hot_shared(e,n,p,old_cd)) hotload_command("del:",old_cd);
    hot_refresh(&seen,u->dir,u->leaf,path,there ? st.st_ino : 0);
    putf(o,"{\"path\":"); put_str(o,path); hot_seen_json(o,&seen);
    putf(o,",\"sha256\":\"%s\",\"macho\":%s,\"cdhash\":",new_sha,!sign || strcmp(sign,"not-macho") ? "true" : "false");
    if(cd[0]) putf(o,"\"%s\"",cd); else putf(o,"null");
    putf(o,",\"cdhash_reg\":%s,\"reason\":",reg ? "false" : "true");
    if(reg) putf(o,"\"%s\"",reason); else putf(o,"null");
    putf(o,",\"orig\":%s,\"new\":%s,\"unchanged\":%s}",p->orig ? "true" : "false",there ? "false" : "true",same ? "true" : "false");
    return o->bad ? "reply-too-large" : NULL;
}
static void hot_push(Conn *s,Args *a) {
    char path[PATH_TEXT]; uint64_t size,force,reg; int given; HotOptions h={0}; const char *v=arg(a,"path");
    if(!v || !path_clean(v,path)) { reject(s,"bad-path"); return; }
    if(!hot_target(path)) { reject(s,"path-not-allowed"); return; }
    h.has_mode=arg(a,"mode")!=NULL;
    int program=!strncmp(path,HOT_BIN,strlen(HOT_BIN)) || !strncmp(path,HOT_LIB,strlen(HOT_LIB));
    if(!arg(a,"size") || !arg_num(a,"size",0,1,LIMIT,&size) || !arg_num(a,"force",0,0,1,&force) || !arg_num(a,"cdhash",1,0,1,&reg) ||
       !arg_mode(a,"mode",program ? 0755 : 0644,&h.mode) || !sha_arg(a,h.want,&given) || !given || !args_ok(a)) { reject(s,"bad-arguments"); return; }
    h.force=(int)force; h.register_it=(int)reg;
    Upload u;
    if(upload(s,&u,path,size,h.want)) {
        char text[PATH_TEXT*3]; Out o={text,0,sizeof text,0};
        HotEntry *e=calloc(HOT_MAX+1,sizeof *e);
        const char *bad="no-memory";
        if(e) { pthread_mutex_lock(&hot_mu); bad=hot_publish(s,&u,path,&h,e,&o); pthread_mutex_unlock(&hot_mu); }
        free(e);
        if(bad) reject(s,bad); else sendf(s,END,o.p,(unsigned)o.n);
    }
    upload_drop(&u);
}
static const char *hot_undo(Conn *s,int dir,const char *path,const char *leaf,HotEntry *e,const char **action,HotSeen *seen) {
    char orig[272],sha[65]="",gone[41]; struct stat st={0},kept_st;
    snprintf(orig,sizeof orig,"%s.orig",leaf);
    unsigned n=hot_load(e);
    HotEntry *p=hot_find(e,n,path);
    int kept=!fstatat(dir,orig,&kept_st,AT_SYMLINK_NOFOLLOW) && S_ISREG(kept_st.st_mode);
    int there=hot_digest(dir,leaf,s->data,sha,&st);
    if(there<0) return "not-a-regular-file";
    if(!p && !kept) return "not-overlaid";
    int ours=!p || !there || !strcmp(sha,p->sha) || !strcmp(sha,p->before);
    if(!ours) { // the system wrote its own copy since the push (it does so at every start): that one stays
        *action="already-replaced";
        if(kept && unlinkat(dir,orig,0)) return why(errno);
    } else if(kept) {
        *action="restored";
        if(renameat(dir,orig,dir,leaf)) return why(errno);
    } else if(p->orig) return "original-missing";
    else {
        *action="removed";
        if(there && unlinkat(dir,leaf,0)) return why(errno);
    }
    fsync(dir);
    hot_refresh(seen,dir,leaf,path,there ? st.st_ino : 0);
    if(p) {
        strcpy(gone,p->cdhash);
        *p=e[--n]; // the record goes last: an interrupted revert can be repeated
        if(!hot_save(e,n)) return "record-failed";
        if(gone[0] && !hot_shared(e,n,NULL,gone)) hotload_command("del:",gone);
    }
    return NULL;
}
static void hot_revert(Conn *s,Args *a) {
    char path[PATH_TEXT],leaf[256]; const char *v=arg(a,"path"),*action="",*bad="no-memory"; HotSeen seen={0};
    if(!v || !path_clean(v,path) || !args_ok(a)) { reject(s,"bad-path"); return; }
    if(!hot_target(path)) { reject(s,"path-not-allowed"); return; }
    int dir=path_parent(path,leaf);
    if(dir<0) { reject(s,why(errno)); return; }
    HotEntry *e=calloc(HOT_MAX+1,sizeof *e);
    if(e) { pthread_mutex_lock(&hot_mu); bad=hot_undo(s,dir,path,leaf,e,&action,&seen); pthread_mutex_unlock(&hot_mu); }
    free(e); close(dir);
    if(bad) { reject(s,bad); return; }
    char text[PATH_TEXT*3]; Out o={text,0,sizeof text,0};
    putf(&o,"{\"path\":"); put_str(&o,path); putf(&o,",\"action\":\"%s\"",action); hot_seen_json(&o,&seen); putf(&o,"}"); send_out(s,OK,&o);
}

typedef struct { Conn *s; Out o; const HotEntry *e; unsigned n,rows; const char *table; unsigned char *buf; int ok; } HotList;
static void hot_row(HotList *l,const char *path,const HotEntry *p) {
    char leaf[256],orig[272],sha[65],kept[65]; struct stat st,old;
    int dir=path_parent(path,leaf),there=-1,has=0;
    if(dir>=0) {
        snprintf(orig,sizeof orig,"%s.orig",leaf);
        there=hot_digest(dir,leaf,l->buf,sha,&st); has=hot_digest(dir,orig,l->buf,kept,&old);
        close(dir);
    }
    const char *state=there<0 ? "unreadable" : !there ? "missing" : !p ? "untracked" :
        !strcmp(sha,p->sha) ? "active" : has>0 && !strcmp(sha,kept) ? "original" : "replaced";
    putf(&l->o,"{\"path\":"); put_str(&l->o,path);
    putf(&l->o,",\"state\":\"%s\",\"sha256\":",state);
    if(there>0) putf(&l->o,"\"%s\",\"size\":%lld",sha,(long long)st.st_size); else putf(&l->o,"null,\"size\":null");
    putf(&l->o,",\"orig\":%s,\"orig_sha256\":",has>0 ? "true" : "false");
    if(has>0) putf(&l->o,"\"%s\"",kept); else putf(&l->o,"null");
    putf(&l->o,",\"cdhash\":");
    if(p && p->cdhash[0]) putf(&l->o,"\"%s\",\"slot\":%s",p->cdhash,hotload_has(l->table,p->cdhash) ? "true" : "false");
    else putf(&l->o,"null,\"slot\":false");
    putf(&l->o,"}"); l->rows++;
    l->ok=row_end(l->s,&l->o);
}
// Finds .orig files that no record mentions, for example after the store was erased.
static void hot_scan(HotList *l,int fd,const char *path,int depth) {
    DIR *d=fdopendir(fd); struct dirent *e; char name[PATH_TEXT];
    if(!d) { close(fd); return; }
    while(l->ok && (e=readdir(d))) {
        struct stat st; size_t n=strlen(e->d_name);
        if(e->d_name[0]=='.' || fstatat(dirfd(d),e->d_name,&st,AT_SYMLINK_NOFOLLOW) || strlen(path)+n>=sizeof name-1) continue;
        snprintf(name,sizeof name,"%.700s%.255s",path,e->d_name);
        if(S_ISDIR(st.st_mode) && depth) {
            int sub=openat(dirfd(d),e->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            strcat(name,"/");
            if(sub>=0) hot_scan(l,sub,name,depth-1);
        } else if(S_ISREG(st.st_mode) && n>5 && !strcmp(e->d_name+n-5,".orig")) {
            name[strlen(name)-5]=0;
            if(!hot_find((HotEntry *)(uintptr_t)l->e,l->n,name) && hot_target(name)) hot_row(l,name,NULL);
        }
    }
    closedir(d);
}
static void hot_list(Conn *s,Args *a) {
    if(!args_ok(a)) { reject(s,"bad-arguments"); return; }
    char table[PDX_HOTCDH_TEXT]="",end[256];
    int off=hotload_read(table);
    if(off) table[0]=0;
    HotEntry *e=calloc(HOT_MAX+1,sizeof *e); unsigned char *buf=malloc(CHUNK);
    if(!e || !buf) { free(e); free(buf); reject(s,"no-memory"); return; }
    pthread_mutex_lock(&hot_mu); unsigned n=hot_load(e); pthread_mutex_unlock(&hot_mu); // names only: a slow host must not block a push
    HotList l={s,rows(s),e,n,0,table,buf,sendf(s,OK,NULL,0)};
    for(unsigned i=0;l.ok && i<n;i++) hot_row(&l,e[i].path,e+i);
    for(int i=0;l.ok && hot_roots[i];i++) {
        char root[PATH_TEXT]; snprintf(root,sizeof root,"%.*s",(int)strlen(hot_roots[i])-1,hot_roots[i]);
        int fd=path_open(root,O_RDONLY|O_DIRECTORY);
        if(fd>=0) hot_scan(&l,fd,hot_roots[i],strcmp(hot_roots[i],"/private/var/tmp/") ? 3 : 0);
    }
    free(e); free(buf);
    if(!l.ok || !rows_end(s,&l.o)) return;
    Out o={end,0,sizeof end,0};
    putf(&o,"{\"entries\":%u,\"hotload\":",l.rows); hotload_json(&o); putf(&o,"}");
    sendf(s,END,o.p,(unsigned)o.n);
}
