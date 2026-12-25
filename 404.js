// support.awdpi.org/expenses → support.awdpi.org/#/expenses: short addresses to write in a mail.
location.replace("/#/" + location.pathname.replace(/^\/+|\/+$/g, "").replace(/[^a-z0-9-]/g, ""));
