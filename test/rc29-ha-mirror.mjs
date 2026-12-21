// Attended lab evidence only. No device operations or deployment authority.
// Supply contemporaneous tmsh output filtered to the single test TCP listener.
function observe({failover,sync,mirror,connections}) {
 const role=/^Failover (active|standby)\b/.exec(failover.trim())?.[1];
 if(!role || !/^Status\s+In Sync\s*$/m.test(sync))throw Error('Check election and synchronize all groups');
 const rows=mirror.trim().split(/\r?\n/).map(s=>s.trim().split(/\s+/)).filter(r=>r[0]==='traffic-group-1');
 if(!rows.length)throw Error('Missing mirror status');
 const workers=new Set();
 let copies=0;
 for(const row of rows){
   // 17.5.1.6 reports cumulative transport errors, then current L4/L7 counts.
   if(row.length!==11 || !/^\[0\.\d+\]$/.test(row[1]) || workers.has(row[1]) ||
      row[2]!=='connected' || row.slice(4).some(v=>!/^\d+$/.test(v)) || row[10]!=='0')
     throw Error('Wait for connected channels and drain unmirrored flows');
   workers.add(row[1]);
   copies+=Number(row[9]);
 }
 if(!copies)throw Error('No full proxy mirror copies');
 const lines=connections.trim().split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
 if(lines.length!==3 || lines[0]!=='Sys::Connections' || !/^Total records returned:\s+1$/.test(lines[2]))
   throw Error('Require a single test flow');
 const tuple=lines[1].split(/\s+/);
 if(tuple[4]!=='tcp' || tuple[1]!=='198.18.77.3:8080' || !/^198\.18\.77\.4:\d+$/.test(tuple[0]) ||
    !/^198\.18\.78\.3:\d+$/.test(tuple[2]) || !/^198\.18\.78\.[45]:8443$/.test(tuple[3]))
   throw Error('Unexpected lab flow');
 return {role,workers:[...workers].sort().join(','),flow:tuple.slice(0,4).join(' ')};
}

export function checkMirror(left,right){
 const a=observe(left), b=observe(right);
 if(a.role===b.role || a.workers!==b.workers || a.flow!==b.flow)
   throw Error('Require complementary roles, matching TMM sets and the same TCP flow');
 return {sample:'MATCHING_MIRROR',deploymentEnabled:false};
}
