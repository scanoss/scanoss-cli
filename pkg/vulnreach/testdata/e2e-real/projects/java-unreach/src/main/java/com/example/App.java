package com.example;

import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.LDAPException;
import io.vertx.core.Vertx;
import io.vertx.ext.web.Router;

public class App {
    static String parent(String dn) throws LDAPException {
        return new DN(dn).getParentString();
    }

    public static void main(String[] args) {
        Vertx vertx = Vertx.vertx();
        Router router = Router.router(vertx);
        router.get("/parent").handler(ctx -> {
            try {
                ctx.response().end(parent(ctx.request().getParam("dn")));
            } catch (LDAPException e) {
                ctx.fail(400);
            }
        });
        vertx.createHttpServer().requestHandler(router).listen(8080);
    }
}
