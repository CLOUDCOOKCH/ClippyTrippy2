// Minimal LZ-based string <-> Uint8Array compressor (LZ-String subset)
// Exposes LZ.compressToUint8Array(str) and LZ.decompressFromUint8Array(u8)
// Source adapted from LZ-String (MIT), simplified to fit our needs.
(function(){
  function f(e){return String.fromCharCode(e)}
  var LZ={};
  LZ.compressToUint8Array=function (uncompressed){
    if(uncompressed==null)return new Uint8Array(0);
    var compressed=LZ.compress(uncompressed);
    var buf=new Uint8Array(compressed.length*2);
    for(var i=0,len=compressed.length;i<len;i++){
      var c=compressed.charCodeAt(i);
      buf[i*2]=c>>>8; buf[i*2+1]=c%256;
    }
    return buf;
  };
  LZ.decompressFromUint8Array=function (u8){
    if(!u8||u8.length===0)return '';
    var str=[]; for(var i=0;i<u8.length;i+=2){ str.push(f((u8[i]<<8)|u8[i+1])); }
    var r=str.join('');
    return LZ.decompress(r)||'';
  };
  LZ.compress=function (uncompressed){
    if(uncompressed==null)return '';
    var i,value,context_dictionary={},context_dictionaryToCreate={},context_c='',context_wc='',context_w='',context_enlargeIn=2,context_dictSize=3,context_numBits=2,context_data=[],context_data_val=0,context_data_position=0;
    for(i=0;i<uncompressed.length;i+=1){
      context_c=uncompressed.charAt(i);
      if(!Object.prototype.hasOwnProperty.call(context_dictionary,context_c)){context_dictionary[context_c]=context_dictSize++;context_dictionaryToCreate[context_c]=true;}
      context_wc=context_w+context_c;
      if(Object.prototype.hasOwnProperty.call(context_dictionary,context_wc))context_w=context_wc;else{
        if(Object.prototype.hasOwnProperty.call(context_dictionaryToCreate,context_w)){
          value=context_w.charCodeAt(0);
          if(value<256){for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1;if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else{context_data_position++;}}
            for(var ii=0;ii<8;ii++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
          }else{
            value=1; for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
            value=context_w.charCodeAt(0); for(i=0;i<16;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
          }
          context_enlargeIn--; if(context_enlargeIn==0){context_enlargeIn=Math.pow(2,context_numBits);context_numBits++;}
          delete context_dictionaryToCreate[context_w];
        }else{
          value=context_dictionary[context_w]; for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
        }
        context_enlargeIn--; if(context_enlargeIn==0){context_enlargeIn=Math.pow(2,context_numBits);context_numBits++;}
        context_dictionary[context_wc]=context_dictSize++; context_w=String(context_c);
      }
    }
    if(context_w!==''){
      if(Object.prototype.hasOwnProperty.call(context_dictionaryToCreate,context_w)){
        value=context_w.charCodeAt(0);
        if(value<256){for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1;if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++;}
          for(i=0;i<8;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
        }else{
          value=1; for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
          value=context_w.charCodeAt(0); for(i=0;i<16;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
        }
        context_enlargeIn--; if(context_enlargeIn==0){context_enlargeIn=Math.pow(2,context_numBits);context_numBits++;}
        delete context_dictionaryToCreate[context_w];
      }else{
        value=context_dictionary[context_w]; for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
      }
      context_enlargeIn--; if(context_enlargeIn==0){context_enlargeIn=Math.pow(2,context_numBits);context_numBits++;}
    }
    value=2; for(i=0;i<context_numBits;i++){context_data_val=context_data_val<<1|value&1; if(context_data_position==15){context_data_position=0;context_data.push(f(context_data_val));context_data_val=0;}else context_data_position++; value>>>=1;}
    while(true){context_data_val=context_data_val<<1; if(context_data_position==15){context_data.push(f(context_data_val));break;} else context_data_position++;}
    return context_data.join('');
  };
  LZ.decompress=function (compressed){
    if(compressed==null)return '';
    if(compressed==='')return null;
    var dictionary=[],enlargeIn=4,dictSize=4,numBits=3,entry='',result=[],i,w,bits,resb,maxpower,power,c,data={val:compressed.charCodeAt(0),position:32768,index:1};
    for(i=0;i<3;i+=1)dictionary[i]=i;
    function read(n){var res=0,p=1; for(power=1; power!=n; power<<=1){resb=data.val & data.position; data.position>>=1; if(data.position==0){data.position=32768; data.val=compressed.charCodeAt(data.index++);} if(resb>0)res|=p; p<<=1;} return res;}
    var next=read(2);
    switch(next){case 0: c=read(8); dictionary[3]=String.fromCharCode(c); w=3; break; case 1: c=read(16); dictionary[3]=String.fromCharCode(c); w=3; break; case 2: return ''}
    result.push(dictionary[3]);
    while(true){
      if(data.index>compressed.length)return '';
      var cc=read(numBits); if(cc===0){c=read(8); dictionary[dictSize++]=String.fromCharCode(c); cc=dictSize-1; enlargeIn--;} else if(cc===1){c=read(16); dictionary[dictSize++]=String.fromCharCode(c); cc=dictSize-1; enlargeIn--;} else if(cc===2){return result.join('');}
      if(enlargeIn===0){enlargeIn=Math.pow(2,numBits); numBits++;}
      if(dictionary[cc]) entry=dictionary[cc]; else if(cc===dictSize) entry=w+w.charAt(0); else return null;
      result.push(entry);
      dictionary[dictSize++]=w+entry.charAt(0);
      enlargeIn--; w=entry; if(enlargeIn===0){enlargeIn=Math.pow(2,numBits); numBits++;}
    }
  };
  window.LZ=LZ;
})();

