// Attended TMOS 17.5.1.6 two-worker lab evidence only. No device operations
// or deployment authority. Caller supplies contemporaneous failover output,
// the sync Status line, both traffic-group-1 rows and the filtered TCP table.
// Do not select only the first match from concatenated samples.
const count=/^(?:0|[1-9]\d*)$/;
function rows(text){
 return text.trim().split(/\r?\n/).map(s=>s.trim().split(/\s+/));
}

function observe({failover,sync,mirror,connections}) {
 const role=/^Failover[ \t]+(active|standby)(?: for \d+d (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)?$/.exec(failover.trim())?.[1];
 if(!role || !/^Status[ \t]+In Sync$/.test(sync.trim()))throw Error('Check election and synchronize all groups');
 const workers=new Map();
 for(const row of rows(mirror)){
   // Cumulative transport errors may differ. Test current L7 copies on
   // the flow's own worker, and require zero current L7 failures on both.
   const id=/^\[0\.([01])\]$/.exec(row[1])?.[1];
   if(row.length!==11 || row[0]!=='traffic-group-1' || !id || workers.has(id) ||
      row[2]!=='connected' || row[3]!=='closed' ||
      row.slice(4).some(v=>!count.test(v)||!Number.isSafeInteger(Number(v))) || row[10]!=='0')
     throw Error('Wait for connected channels and drain unmirrored flows');
   workers.set(id,row[9]);
 }
 if(workers.size!==2)throw Error('Require both lab TMM workers');
 const lines=connections.trim().split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
 if(lines.length!==3 || lines[0]!=='Sys::Connections' || !/^Total records returned:\s+1$/.test(lines[2]))
   throw Error('Require a single test flow');
 const tuple=lines[1].split(/\s+/);
 const port=(value,prefix)=>value.startsWith(prefix)&&/^[1-9]\d{0,4}$/.test(value.slice(prefix.length))&&Number(value.slice(prefix.length))<=65535;
 const worker=/^([01])\)$/.exec(tuple[7])?.[1];
 if(tuple.length!==10 || tuple[4]!=='tcp' || tuple[1]!=='198.18.77.3:8080' ||
    !port(tuple[0],'198.18.77.4:') || !port(tuple[2],'198.18.78.3:') || !/^198\.18\.78\.[45]:8443$/.test(tuple[3]) ||
    !count.test(tuple[5]) || !Number.isSafeInteger(Number(tuple[5])) || tuple[6]!=='(tmm:' ||
    !worker || tuple[8]!=='none' || tuple[9]!=='none')
   throw Error('Unexpected lab flow');
 if(workers.get(worker)==='0')throw Error('No full proxy mirror copies on the flow worker');
 return {role,worker,copies:[workers.get('0'),workers.get('1')].join(','),flow:tuple.slice(0,4).join(' ')};
}

export function checkMirror(left,right){
 const a=observe(left), b=observe(right);
 if(a.role===b.role || a.worker!==b.worker || a.copies!==b.copies || a.flow!==b.flow)
   throw Error('Require complementary roles, matching TMM copies and the same TCP flow');
 return {sample:'MATCHING_MIRROR',deploymentEnabled:false};
}
