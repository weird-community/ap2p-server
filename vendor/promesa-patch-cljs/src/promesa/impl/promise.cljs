(ns promesa.impl.promise
  "The promise implementation of promesa 12.0.1 with the fix of
promesa-patch-cljs.

promesa's own namespaces (promesa.impl, promesa.exec) require this
namespace. The promesa jar provides it as the JavaScript file
promesa/impl/promise.js; shadow-cljs resolves a required namespace from a
.cljs or .cljc file of that name before it consults its index of the
JavaScript files of the classpath, so this file is the one compiled, in
development and release builds and whatever the order of the classpath.
The implementation is src/promesa_patch_cljs/promise.js, provided as
promesa_patch_cljs.promise, a name the jar does not contain, so no two
files of the classpath share a path. Every name promesa reads from this
namespace is re-exported below."
  (:require [promesa-patch-cljs.promise :as patched]))

(def PromiseImpl patched/PromiseImpl)
(def CancellationError patched/CancellationError)
(def PENDING patched/PENDING)
(def RESOLVED patched/RESOLVED)
(def REJECTED patched/REJECTED)
(def nextTick patched/nextTick)
(def isThenable patched/isThenable)
(def isCancellationError patched/isCancellationError)
(def coerce patched/coerce)
(def create patched/create)
(def deferred patched/deferred)
(def resolved patched/resolved)
(def rejected patched/rejected)
(def all patched/all)
(def race patched/race)
