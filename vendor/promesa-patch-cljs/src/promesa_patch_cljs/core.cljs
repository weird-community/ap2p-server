(ns promesa-patch-cljs.core
  "The one question a consumer can ask of the patch: is it the promise
implementation promesa is running on in this build."
  (:require [promesa.impl.promise :as impl]
            [promesa-patch-cljs.promise :as patched]))

(def +promesa-version+
  "The promesa release the patched implementation is a copy of."
  "12.0.1")

(defn installed?
  "True when the namespace promesa.impl.promise of this build is the patched
implementation of this library, false when it is another one (the promesa
jar's own file, or another replacement). Takes no argument."
  []
  (identical? impl/PromiseImpl patched/PromiseImpl))
