// Code generated once from .handoff research (mapping of each service's
// "Identity Policy-based Authorization" table); now kept by hand against
// those tables. Each entry names its table.

package actions

// tagKeys are the tag condition keys each action supplies, by action.
var tagKeys = map[string]TagKeys{
	"vpc:vpcs:create":                               {RequestTag: true, Keys: true},                                                     // t-vpc
	"vpc:vpcs:get":                                  {ResourceTag: []TagType{{Type: "vpc"}}},                                            // t-vpc
	"vpc:vpcs:update":                               {ResourceTag: []TagType{{Type: "vpc"}}},                                            // t-vpc
	"vpc:vpcs:delete":                               {ResourceTag: []TagType{{Type: "vpc"}}},                                            // t-vpc
	"vpc:vpcs:createTags":                           {ResourceTag: []TagType{{Type: "vpc"}}, RequestTag: true, Keys: true},              // t-vpc
	"vpc:vpcs:deleteTags":                           {ResourceTag: []TagType{{Type: "vpc"}}, Keys: true},                                // t-vpc
	"vpc:subnets:create":                            {ResourceTag: []TagType{{Type: "vpc"}}, RequestTag: true, Keys: true},              // t-vpc
	"vpc:subnets:get":                               {ResourceTag: []TagType{{Type: "subnet"}}},                                         // t-vpc
	"vpc:subnets:update":                            {ResourceTag: []TagType{{Type: "subnet"}}},                                         // t-vpc
	"vpc:subnets:delete":                            {ResourceTag: []TagType{{Type: "subnet"}}},                                         // t-vpc
	"vpc:subnets:createTags":                        {ResourceTag: []TagType{{Type: "subnet"}}, RequestTag: true, Keys: true},           // t-vpc
	"vpc:subnets:deleteTags":                        {ResourceTag: []TagType{{Type: "subnet"}}, Keys: true},                             // t-vpc
	"vpc:securityGroups:create":                     {RequestTag: true, Keys: true},                                                     // t-vpc
	"vpc:securityGroups:get":                        {ResourceTag: []TagType{{Type: "securityGroup"}}},                                  // t-vpc
	"vpc:securityGroups:update":                     {ResourceTag: []TagType{{Type: "securityGroup"}}},                                  // t-vpc
	"vpc:securityGroups:delete":                     {ResourceTag: []TagType{{Type: "securityGroup"}}},                                  // t-vpc
	"vpc:securityGroups:createTags":                 {ResourceTag: []TagType{{Type: "securityGroup"}}, RequestTag: true, Keys: true},    // t-vpc
	"vpc:securityGroups:deleteTags":                 {ResourceTag: []TagType{{Type: "securityGroup"}}, Keys: true},                      // t-vpc
	"vpc:securityGroupRules:create":                 {ResourceTag: []TagType{{Type: "securityGroup"}}},                                  // t-vpc
	"vpc:ports:get":                                 {ResourceTag: []TagType{{Type: "port"}}},                                           // t-vpc
	"eip:publicIps:get":                             {ResourceTag: []TagType{{Type: "publicip"}}},                                       // t-eip
	"eip:publicIps:update":                          {ResourceTag: []TagType{{Type: "publicip"}}},                                       // t-eip
	"eip:publicIps:delete":                          {ResourceTag: []TagType{{Type: "publicip"}}},                                       // t-eip
	"eip:publicIps:associateInstance":               {ResourceTag: []TagType{{Type: "publicip"}}},                                       // t-eip
	"eip:publicIps:disassociateInstance":            {ResourceTag: []TagType{{Type: "publicip"}}},                                       // t-eip
	"eip:publicIps:createTags":                      {ResourceTag: []TagType{{Type: "publicip"}}, RequestTag: true, Keys: true},         // t-eip
	"eip:publicIps:deleteTags":                      {ResourceTag: []TagType{{Type: "publicip"}}, Keys: true},                           // t-eip
	"eip:bandwidths:get":                            {ResourceTag: []TagType{{Type: "bandwidth"}}},                                      // t-eip
	"eip:bandwidths:update":                         {ResourceTag: []TagType{{Type: "bandwidth"}}},                                      // t-eip
	"eip:bandwidths:delete":                         {ResourceTag: []TagType{{Type: "bandwidth"}}},                                      // t-eip
	"eip:bandwidths:insertPublicIps":                {ResourceTag: []TagType{{Type: "bandwidth"}}},                                      // t-eip
	"eip:bandwidths:removePublicIps":                {ResourceTag: []TagType{{Type: "bandwidth"}}},                                      // t-eip
	"nat:natGateways:create":                        {RequestTag: true, Keys: true},                                                     // t-nat
	"nat:natGateways:get":                           {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:natGateways:update":                        {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:natGateways:delete":                        {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:natGateways:createTags":                    {ResourceTag: []TagType{{Type: "gateway"}}, RequestTag: true, Keys: true},          // t-nat
	"nat:natGateways:deleteTags":                    {ResourceTag: []TagType{{Type: "gateway"}}, RequestTag: true, Keys: true},          // t-nat
	"nat:natGateways:listTags":                      {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:snatRules:create":                          {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:snatRules:get":                             {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:snatRules:update":                          {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:snatRules:delete":                          {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:dnatRules:create":                          {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:dnatRules:get":                             {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:dnatRules:update":                          {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:dnatRules:delete":                          {ResourceTag: []TagType{{Type: "gateway"}}},                                        // t-nat
	"nat:privateNatGateways:create":                 {RequestTag: true, Keys: true},                                                     // t-nat
	"nat:privateNatGateways:get":                    {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:privateNatGateways:update":                 {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:privateNatGateways:delete":                 {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:privateNatGateways:createTags":             {ResourceTag: []TagType{{Type: "privateGateway"}}, RequestTag: true, Keys: true},   // t-nat
	"nat:privateNatGateways:deleteTags":             {ResourceTag: []TagType{{Type: "privateGateway"}}, RequestTag: true, Keys: true},   // t-nat
	"nat:privateNatGateways:listTags":               {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:transitSubnets:create":                     {RequestTag: true, Keys: true},                                                     // t-nat
	"nat:transitSubnets:get":                        {ResourceTag: []TagType{{Type: "transitSubnet"}}},                                  // t-nat
	"nat:transitSubnets:update":                     {ResourceTag: []TagType{{Type: "transitSubnet"}}},                                  // t-nat
	"nat:transitSubnets:delete":                     {ResourceTag: []TagType{{Type: "transitSubnet"}}},                                  // t-nat
	"nat:transitSubnets:createTags":                 {ResourceTag: []TagType{{Type: "transitSubnet"}}, RequestTag: true, Keys: true},    // t-nat
	"nat:transitSubnets:deleteTags":                 {ResourceTag: []TagType{{Type: "transitSubnet"}}, RequestTag: true, Keys: true},    // t-nat
	"nat:transitSubnets:listTags":                   {ResourceTag: []TagType{{Type: "transitSubnet"}}},                                  // t-nat
	"nat:privateNatTransitIps:create":               {ResourceTag: []TagType{{"vpc", "subnet"}}, RequestTag: true, Keys: true},          // t-nat
	"nat:privateNatTransitIps:get":                  {ResourceTag: []TagType{{Type: "privateTransitIp"}}},                               // t-nat
	"nat:privateNatTransitIps:delete":               {ResourceTag: []TagType{{Type: "privateTransitIp"}}},                               // t-nat
	"nat:privateNatTransitIps:createTags":           {ResourceTag: []TagType{{Type: "privateTransitIp"}}, RequestTag: true, Keys: true}, // t-nat
	"nat:privateNatTransitIps:deleteTags":           {ResourceTag: []TagType{{Type: "privateTransitIp"}}, RequestTag: true, Keys: true}, // t-nat
	"nat:privateNatTransitIps:listTags":             {ResourceTag: []TagType{{Type: "privateTransitIp"}}},                               // t-nat
	"nat:privateNatSnatRules:create":                {ResourceTag: []TagType{{Type: "privateGateway"}, {Type: "privateTransitIp"}}},     // t-nat
	"nat:privateNatSnatRules:get":                   {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:privateNatSnatRules:update":                {ResourceTag: []TagType{{Type: "privateGateway"}, {Type: "privateTransitIp"}}},     // t-nat
	"nat:privateNatSnatRules:delete":                {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:privateNatDnatRules:create":                {ResourceTag: []TagType{{Type: "privateGateway"}, {Type: "privateTransitIp"}}},     // t-nat
	"nat:privateNatDnatRules:get":                   {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"nat:privateNatDnatRules:update":                {ResourceTag: []TagType{{Type: "privateGateway"}, {Type: "privateTransitIp"}}},     // t-nat
	"nat:privateNatDnatRules:delete":                {ResourceTag: []TagType{{Type: "privateGateway"}}},                                 // t-nat
	"elb:loadbalancers:create":                      {RequestTag: true, Keys: true},                                                     // t-elb
	"elb:loadbalancers:show":                        {ResourceTag: []TagType{{Type: "loadbalancer"}}},                                   // t-elb
	"elb:loadbalancers:update":                      {ResourceTag: []TagType{{Type: "loadbalancer"}}},                                   // t-elb
	"elb:loadbalancers:delete":                      {ResourceTag: []TagType{{Type: "loadbalancer"}}},                                   // t-elb
	"elb:listeners:create":                          {ResourceTag: []TagType{{Type: "loadbalancer"}}, RequestTag: true, Keys: true},     // t-elb
	"elb:listeners:show":                            {ResourceTag: []TagType{{Type: "listener"}}},                                       // t-elb
	"elb:listeners:update":                          {ResourceTag: []TagType{{Type: "listener"}}},                                       // t-elb
	"elb:listeners:delete":                          {ResourceTag: []TagType{{Type: "listener"}}},                                       // t-elb
	"elb:pools:create":                              {ResourceTag: []TagType{{Type: "listener"}, {Type: "loadbalancer"}}},               // t-elb
	"elb:l7policies:create":                         {ResourceTag: []TagType{{Type: "listener"}}},                                       // t-elb
	"elb:l7policies:update":                         {ResourceTag: []TagType{{Type: "listener"}}},                                       // t-elb
	"ecs:cloudServers:createServers":                {RequestTag: true, Keys: true},                                                     // t-ecs
	"ecs:cloudServers:showServer":                   {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:updateServer":                 {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:deleteServers":                {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:start":                        {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:stop":                         {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:reboot":                       {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:resize":                       {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:listServerVolumeAttachments":  {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:showServerBlockDevice":        {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:attach":                       {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:detachVolume":                 {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:updateServerBlockDevice":      {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-ecs
	"ecs:cloudServers:batchCreateServerTags":        {RequestTag: true, Keys: true},                                                     // t-ecs
	"ecs:cloudServers:batchDeleteServerTags":        {RequestTag: true, Keys: true},                                                     // t-ecs
	"evs:volumes:create":                            {RequestTag: true, Keys: true},                                                     // t-evs
	"evs:volumes:get":                               {ResourceTag: []TagType{{Type: "volume"}}},                                         // t-evs
	"evs:volumes:update":                            {ResourceTag: []TagType{{Type: "volume"}}},                                         // t-evs
	"evs:volumes:delete":                            {ResourceTag: []TagType{{Type: "volume"}}},                                         // t-evs
	"evs:volumes:resize":                            {ResourceTag: []TagType{{Type: "volume"}}},                                         // t-evs
	"evs:volumes:tagResource":                       {ResourceTag: []TagType{{Type: "volume"}}, RequestTag: true, Keys: true},           // t-evs
	"evs:volumes:unTagResource":                     {ResourceTag: []TagType{{Type: "volume"}}, Keys: true},                             // t-evs
	"evs:volumes:listTagsForResource":               {ResourceTag: []TagType{{Type: "volume"}}},                                         // t-evs
	"evs:snapshots:create":                          {ResourceTag: []TagType{{Type: "volume"}}},                                         // t-evs
	"evs:snapshots:get":                             {ResourceTag: []TagType{{Type: "snapshot"}}},                                       // t-evs
	"evs:snapshots:update":                          {ResourceTag: []TagType{{Type: "snapshot"}}},                                       // t-evs
	"evs:snapshots:delete":                          {ResourceTag: []TagType{{Type: "snapshot"}}},                                       // t-evs
	"evs:snapshots:rollback":                        {ResourceTag: []TagType{{Type: "snapshot"}, {Type: "volume"}}},                     // t-evs
	"ims:images:updateImage":                        {ResourceTag: []TagType{{Type: "image"}}},                                          // t-ims
	"ims:images:deleteImage":                        {ResourceTag: []TagType{{Type: "image"}}},                                          // t-ims
	"ims:serverImages:create":                       {RequestTag: true, Keys: true},                                                     // t-ims
	"ims:images:setTags":                            {ResourceTag: []TagType{{Type: "image"}}, RequestTag: true, Keys: true},            // t-ims
	"ims:images:setOrDeleteTags":                    {RequestTag: true, Keys: true},                                                     // t-ims
	"ims:images:deleteTags":                         {ResourceTag: []TagType{{Type: "image"}}, RequestTag: true, Keys: true},            // t-ims
	"ims:images:showImageTags":                      {ResourceTag: []TagType{{Type: "image"}}},                                          // t-ims
	"rds:instance:deleteInstance":                   {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-rds
	"rds:instance:restart":                          {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-rds
	"rds:instance:extendSpace":                      {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-rds
	"rds:instance:createTag":                        {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-rds
	"rds:instance:deleteTag":                        {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-rds
	"rds:instance:get":                              {ResourceTag: []TagType{{Type: "instance"}}},                                       // t-rds
	"obs:bucket:deleteBucket":                       {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:headBucket":                         {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketLocation":                  {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:listBucket":                         {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:listBucketMultipartUploads":         {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:listBucketVersions":                 {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketAcl":                       {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketPolicy":                    {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketVersioning":                {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketCORS":                      {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getLifecycleConfiguration":          {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketTagging":                   {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketWebsite":                   {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketLogging":                   {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getEncryptionConfiguration":         {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:putEncryptionConfiguration":         {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketQuota":                     {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketStorage":                   {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketStoragePolicy":             {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getReplicationConfiguration":        {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketInventoryConfiguration":    {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketCustomDomainConfiguration": {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getBucketObjectLockConfiguration":   {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"obs:bucket:getDirectColdAccessConfiguration":   {ResourceTag: []TagType{{Type: "bucket"}}},                                         // t-obs
	"cts:tag:create":                                {RequestTag: true, Keys: true},                                                     // t-cts
	"cts:tag:delete":                                {RequestTag: true, Keys: true},                                                     // t-cts
	"cts:resourceTag:create":                        {ResourceTag: []TagType{{Type: "tracker"}}, RequestTag: true, Keys: true},          // t-cts
	"cts:resourceTag:delete":                        {ResourceTag: []TagType{{Type: "tracker"}}},                                        // t-cts
	"kms:cmk:create":                                {RequestTag: true, Keys: true},                                                     // t-kms
	"kms:cmk:enable":                                {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:disable":                               {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:get":                                   {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:createDataKey":                         {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:createDataKeyWithoutPlaintext":         {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:encryptDataKey":                        {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:decryptDataKey":                        {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:encryptData":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:decryptData":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:sign":                                  {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:verify":                                {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:generateMac":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:verifyMac":                             {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:getPublicKey":                          {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:scheduleKeyDeletion":                   {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:cancelKeyDeletion":                     {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:updateKeyAlias":                        {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:updateKeyDescription":                  {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:createGrant":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:listGrants":                            {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:retireGrant":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:revokeGrant":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:enableRotation":                        {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:updateRotation":                        {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:disableRotation":                       {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:getRotation":                           {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"kms:cmk:createTag":                             {ResourceTag: []TagType{{Type: "KeyId"}}, RequestTag: true, Keys: true},            // t-kms
	"kms:cmk:createTags":                            {ResourceTag: []TagType{{Type: "KeyId"}}, RequestTag: true, Keys: true},            // t-kms
	"kms:cmk:deleteTag":                             {ResourceTag: []TagType{{Type: "KeyId"}}, Keys: true},                              // t-kms
	"kms:cmk:getTags":                               {ResourceTag: []TagType{{Type: "KeyId"}}},                                          // t-kms
	"sts:agencies:assume":                           {ResourceTag: []TagType{{"iam", "agency"}}, RequestTag: true, Keys: true},          // t-sts
	"sts::tagSession":                               {ResourceTag: []TagType{{"iam", "agency"}}, RequestTag: true, Keys: true},          // t-sts
	"sts::setSourceIdentity":                        {ResourceTag: []TagType{{"iam", "agency"}}},                                        // t-sts
	"iam:users:getUserV5":                           {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:users:updateUserV5":                        {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:users:deleteUserV5":                        {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:users:showUserLastLoginV5":                 {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:users:listAttachedPoliciesV5":              {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:users:attachPolicyV5":                      {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:users:detachPolicyV5":                      {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:credentials:listCredentialsV5":             {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:credentials:createCredentialV5":            {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:credentials:updateCredentialV5":            {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:credentials:deleteCredentialV5":            {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:credentials:showAccessKeyLastUsedV5":       {ResourceTag: []TagType{{Type: "user"}}},                                           // t-iam
	"iam:agencies:getV5":                            {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:updateV5":                         {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:deleteV5":                         {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:updateTrustPolicyV5":              {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:attachPolicyV5":                   {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:detachPolicyV5":                   {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:listAttachedPoliciesV5":           {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"iam:agencies:deleteServiceLinkedAgencyV5":      {ResourceTag: []TagType{{Type: "agency"}}},                                         // t-iam
	"csms:secret:create":                            {RequestTag: true, Keys: true},                                                     // t-csms
	"csms:secret:get":                               {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:update":                            {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:delete":                            {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:createVersion":                     {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:listVersion":                       {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:getVersion":                        {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:updateVersion":                     {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:getStage":                          {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:updateStage":                       {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:deleteStage":                       {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:scheduleDeletion":                  {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:restoreSecret":                     {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:createTag":                         {ResourceTag: []TagType{{Type: "secretName"}}, RequestTag: true, Keys: true},       // t-csms
	"csms:secret:listTags":                          {ResourceTag: []TagType{{Type: "secretName"}}},                                     // t-csms
	"csms:secret:batchCreateOrDeleteTags":           {ResourceTag: []TagType{{Type: "secretName"}}, RequestTag: true, Keys: true},       // t-csms
	"csms:secret:deleteTag":                         {ResourceTag: []TagType{{Type: "secretName"}}, Keys: true},                         // t-csms
	"smn:topic:create":                              {RequestTag: true, Keys: true},                                                     // t-smn
	"smn:topic:updateTopic":                         {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:get":                                 {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:delete":                              {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:listAttributes":                      {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:deleteAttribute":                     {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:updateAttribute":                     {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:subscribe":                           {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:listSubscriptionsByTopic":            {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:deleteSubscription":                  {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:updateSubscription":                  {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:publish":                             {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:tag:create":                                {ResourceTag: []TagType{{Type: "topic"}}, RequestTag: true, Keys: true},            // t-smn
	"smn:tag:delete":                                {ResourceTag: []TagType{{Type: "topic"}}, RequestTag: true, Keys: true},            // t-smn
	"smn:tag:batchModify":                           {ResourceTag: []TagType{{Type: "topic"}}, RequestTag: true, Keys: true},            // t-smn
	"smn:tag:list":                                  {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:createLogTank":                       {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:listLogTank":                         {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:updateLogTank":                       {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:deleteLogTank":                       {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:createKmsKey":                        {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:getKmsKey":                           {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:updateKmsKey":                        {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
	"smn:topic:deleteKmsKey":                        {ResourceTag: []TagType{{Type: "topic"}}},                                          // t-smn
}
