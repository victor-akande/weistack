package server

// obsRows are those of objects. A check on one names its bucket and key,
// and another object can take its key. So pinTargets asks for a lister's
// hash of every object, whether or not its action has a row here.
var obsRows = approvalRows{}
