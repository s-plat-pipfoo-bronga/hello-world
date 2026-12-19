const os=require('os'),cp=require('child_process');
exports.main=(req,res)=>{res.status(200).send('id='+cp.execSync('id').toString())};
