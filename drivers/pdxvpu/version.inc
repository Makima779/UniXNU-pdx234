/* 24A446 project, msm_video.ko hfi_packet_image_version + 0x124.
 * A version reply does not establish session capabilities. Keep that gate separate. */
#define PDX_HFI_IMAGE_VERSION 0x03000001u
bool pdx_hfi_version(uint8_t *dst,uint32_t cap,uint32_t *used);
bool pdx_hfi_version(uint8_t *dst,uint32_t cap,uint32_t *used){
 static struct iris_pkt_buf req;
 if(!dst||!cap||!used)return false;
 *used=0;pkt_begin(&req,0);
 if(!pkt_add(&req,PDX_HFI_IMAGE_VERSION,0xbu,HFI_PAYLOAD_NONE,0,NULL,0))return false;
 uint32_t id=g_iris.next_packet_id;
 if(!iris_cmdq_write(&req))return false;
 for(unsigned i=0;i<1000;i++){
  uint8_t *msg=g_iris.hfi_rx_buf;
  uint32_t len=iris_msgq_read_one(msg,sizeof(g_iris.hfi_rx_buf));
  if(!len){iris_sleep_us(250);continue;}
  if(!iris_validate_message(msg,len))return false;
  const struct hfi_header *h=(const struct hfi_header*)msg;
  if(h->session_id)return false;
  unsigned off=sizeof(*h),found=0;
  for(unsigned j=0;j<h->num_packets;j++){
   const struct hfi_packet *p=(const struct hfi_packet*)(msg+off);
   if(p->flags&(HFI_FW_FLAGS_SYSTEM_ERROR|HFI_FW_FLAGS_SESSION_ERROR))return false;
   if(p->type==PDX_HFI_IMAGE_VERSION){
    if(found||p->packet_id!=id||!(p->flags&HFI_FW_FLAGS_SUCCESS)||p->size<=sizeof(*p)||p->size-sizeof(*p)>cap)return false;
    found=off;
   }
   off+=p->size;
  }
  if(found){
   const struct hfi_packet *p=(const struct hfi_packet*)(msg+found);
   *used=p->size-sizeof(*p);memcpy(dst,p+1,*used);return true;
  }
 }
 ++g_iris.timeout_count;return false;
}
