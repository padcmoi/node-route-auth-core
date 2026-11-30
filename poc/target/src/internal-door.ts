/** Requests heard on the internal listener: a header could be forged from outside, the object identity cannot. */
export const internalRequests = new WeakSet<object>();
