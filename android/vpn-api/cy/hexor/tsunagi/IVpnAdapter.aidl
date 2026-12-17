package cy.hexor.tsunagi;

import android.os.ParcelFileDescriptor;
import cy.hexor.tsunagi.IVpnEvents;

// Only the local interface plan crosses this boundary. The host owns the fd.
interface IVpnAdapter {
    ParcelFileDescriptor establish(String addresses, String routes, String dns,
        int mtu, boolean fullTunnel, long upstream, IVpnEvents events);
    oneway void updateNetwork(long upstream);
}
