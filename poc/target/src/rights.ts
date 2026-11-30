// The rights the accounts, the keys and the routes of the POC speak of.

/** The entry right: an account must hold it for any of its keys to open anything. */
export const ACCESS = "access";
export const VIEW_SERVERS = "servers:::view-servers";
export const CREATE_DATABASES = "databases:::create-databases";

// Held by no account, so by no key: only a signed caller, root, passes.
export const SHUTDOWN = "system:::shutdown";
export const MANAGE_ACCOUNTS = "poc:::manage-accounts";
