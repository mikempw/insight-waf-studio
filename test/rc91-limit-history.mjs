// Preserve both numbering schemes and the original input and diagnostic
// bindings. The two renamed runs use separate ordinals in native evidence.
const members=['MEMBER_FIELDS'],weighted=[...members,'WEIGHTED_MEMBER_LIMIT'];
const nodes=['UNMODELED_FIELD','WEIGHTED_NODE_LIMIT'];
export const limits=[
 [224,586,'22117477a683911240881a112bd3e33d3b7ac03f605c5f8cf5d0326d6cbfbc48',members],
 [225,588,'54c3b6381ec20ff11f2b98491ae239eae58f02b3d78098b89112d754ae1069b9',members],
 [556,787,'8d7ede0e31b8795fa091a7e4196449cf6e3e6cde461d5fad41206a69470ac181',weighted],
 [557,788,'1a06df6b4c286f850dbbfde5fdb955df6ed7632883e81a17ddfaa06750a41667',weighted],
 [565,796,'84ec921b95e9dc00aed2a1f2068d282808bac84bc43c26e8b096adff5f871404',nodes],
 [566,797,'4ed64118a40882f20da121a5af98634535e0bfabbee9459ed8520fcbffb585aa',nodes]
].map(([row,index,digest,prior])=>({row,index,digest,prior,
 failure:prior===nodes?'NODE_CONNECTION_LIMIT':'MEMBER_CONNECTION_LIMIT',
 reviews:prior.filter(c=>c!=='UNMODELED_FIELD')}));
