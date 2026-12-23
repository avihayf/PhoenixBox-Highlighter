package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.repeater.Repeater;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.*;

class ContainerHighlighterTest {

    private static final String COLOR_HEADER = "X-MAC-Container-Color";
    private static final String NAME_HEADER = "X-MAC-Container-Name";

    @Test
    void ignoresOldHeadersAndPreservesTheOriginalRequestWithoutAListener() {
        var highlighter = new ContainerHighlighter(false);
        var request = mock(InterceptedRequest.class);
        var headers = List.of(header(COLOR_HEADER, "red"), header(NAME_HEADER, "Admin"));
        when(request.headers()).thenReturn(headers);
        try (var received = mockStatic(ProxyRequestReceivedAction.class);
             var sent = mockStatic(ProxyRequestToBeSentAction.class)) {
            highlighter.handleRequestReceived(request);
            highlighter.handleRequestToBeSent(request);
            received.verify(() -> ProxyRequestReceivedAction.continueWith(request));
            sent.verify(() -> ProxyRequestToBeSentAction.continueWith(request));
        }
        verify(request, never()).annotations();
        verify(request, never()).withRemovedHeader(anyString());
    }

    // ---- Traffic on a container's listener -------------------------------------------------------

    @Test
    void highlightsAndNamesTrafficFromAContainerListenerWithoutChangingIt() {
        ContainerHighlighter highlighter = listening("Work", "red");

        Annotations annotations = selfAnnotations();
        InterceptedRequest request = mock(InterceptedRequest.class);
        when(request.listenerInterface()).thenReturn("127.0.0.1:18080");
        when(request.annotations()).thenReturn(annotations);

        try (MockedStatic<ProxyRequestReceivedAction> actions = mockStatic(ProxyRequestReceivedAction.class)) {
            ProxyRequestReceivedAction action = mock(ProxyRequestReceivedAction.class);
            actions.when(() -> ProxyRequestReceivedAction.continueWith(request, annotations)).thenReturn(action);

            assertSame(action, highlighter.handleRequestReceived(request));
        }

        verify(annotations).withHighlightColor(HighlightColor.RED);
        // The note is the bare name: the highlight already shows the colour.
        verify(annotations).withNotes("Work");
        verify(request, never()).withRemovedHeader(anyString());
    }

    @Test
    void keepsTheUsersNoteOnContainerListenerTraffic() {
        ContainerHighlighter highlighter = listening("Work", "blue");

        Annotations annotations = selfAnnotations();
        when(annotations.hasNotes()).thenReturn(true);
        InterceptedRequest request = mock(InterceptedRequest.class);
        when(request.listenerInterface()).thenReturn("127.0.0.1:18080");
        when(request.annotations()).thenReturn(annotations);

        try (MockedStatic<ProxyRequestReceivedAction> ignored = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(request);
        }

        verify(annotations).withHighlightColor(HighlightColor.BLUE);
        verify(annotations, never()).withNotes(anyString());
    }

    // ---- Repeater ---------------------------------------------------------------------------------

    @Test
    void offersRepeaterForANoteItWroteAndNumbersTheTabs() {
        Repeater repeater = mock(Repeater.class);
        ContainerHighlighter highlighter = new ContainerHighlighter(false);
        highlighter.initialize(apiWith(mock(Logging.class), repeater));
        highlighter.knownNames().addAll(List.of("Work", "Admin"));

        HttpRequest first = mock(HttpRequest.class);
        HttpRequest second = mock(HttpRequest.class);
        clickMenuItem(highlighter, contextMenuEventFor(notedRequestResponse(first, "Work")));
        clickMenuItem(highlighter, contextMenuEventFor(notedRequestResponse(second, "Admin")));

        verify(repeater).sendToRepeater(first, "1 Work");
        verify(repeater).sendToRepeater(second, "2 Admin");
    }

    @Test
    void ignoresNotesThatAreNotContainerNames() {
        ContainerHighlighter highlighter = new ContainerHighlighter(false);
        highlighter.initialize(apiWith(mock(Logging.class), mock(Repeater.class)));
        highlighter.knownNames().addAll(List.of("Work"));

        assertTrue(highlighter.provideMenuItems(
                contextMenuEventFor(notedRequestResponse(mock(HttpRequest.class), "my own note"))).isEmpty());
        assertTrue(highlighter.provideMenuItems(
                contextMenuEventFor(notedRequestResponse(mock(HttpRequest.class), "🔴 Work"))).isEmpty());
    }

    // ---- Misc -------------------------------------------------------------------------------------

    @Test
    void showsItsReleaseVersionInBurp() {
        Logging logging = mock(Logging.class);
        MontoyaApi api = apiWith(logging);
        new ContainerHighlighter(false).initialize(api);

        String version = ContainerHighlighter.VERSION;
        assertTrue(version.matches("\\d+\\.\\d+\\.\\d+"), "version comes from the build, got: " + version);
        verify(api.extension()).setName("PhoenixBox – Firefox Container Proxy Integration v" + version);
        verify(logging).logToOutput("PhoenixBox – Firefox Container Proxy Integration v" + version + " loaded");
    }

    @Test
    void listenerWinsWhenAnObsoleteHeaderClaimsAnotherColour() {
        var highlighter = listening("Work", "red");
        var request = mock(InterceptedRequest.class);
        when(request.listenerInterface()).thenReturn("127.0.0.1:18080");
        var notes = selfAnnotations();
        when(request.annotations()).thenReturn(notes);
        var headers = List.of(header(COLOR_HEADER, "blue"));
        when(request.headers()).thenReturn(headers);
        try (var actions = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(request);
            actions.verify(() -> ProxyRequestReceivedAction.continueWith(request, notes));
        }
        verify(notes).withHighlightColor(HighlightColor.RED);
        verify(notes).withNotes("Work");
        verify(notes, never()).withHighlightColor(HighlightColor.BLUE);
    }

    // ---- WebSocket integration ---------------------------------------------------------------------

    @Test
    void websocketMessagesKeepFullListenerAttributionAcrossRegistryChanges() {
        var highlighter = new ContainerHighlighter(false);
        highlighter.registry().replace(Map.of(
                ListenerAddress.parse("127.0.0.1:18080"), new ContainerRegistry.Container("one", "Work", "red"),
                ListenerAddress.parse("127.0.0.2:18080"), new ContainerRegistry.Container("two", "Admin", "blue")), Map.of());
        var api = apiWith(mock(Logging.class));
        highlighter.initialize(api);
        var websocket = webSocketHandler(api);
        var one = WebSocketHighlighterTest.upgrade(101, "one", "/chat", false);
        var two = WebSocketHighlighterTest.upgrade(102, "two", "/chat", false);
        when(one.listenerInterface()).thenReturn("127.0.0.1:18080");
        when(two.listenerInterface()).thenReturn("127.0.0.2:18080");
        var oneNotes = selfAnnotations();
        when(one.annotations()).thenReturn(oneNotes);
        var twoNotes = selfAnnotations();
        when(two.annotations()).thenReturn(twoNotes);
        try (var actions = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(one);
            highlighter.handleRequestReceived(two);
        }
        highlighter.registry().clear();
        var first = new WebSocketHighlighterTest.Wire(one);
        var second = new WebSocketHighlighterTest.Wire(two);
        websocket.handleWebSocketCreation(first.creation);
        websocket.handleWebSocketCreation(second.creation);
        WebSocketHighlighterTest.assertLabel(first, HighlightColor.RED, "Work");
        WebSocketHighlighterTest.assertLabel(second, HighlightColor.BLUE, "Admin");
        unload(api);
    }

    @Test
    void websocketIgnoresObsoleteColourEvenAfterHandshakeEdits() {
        var highlighter = new ContainerHighlighter(false);
        var api = apiWith(mock(Logging.class));
        highlighter.initialize(api);
        var websocket = webSocketHandler(api);
        var received = WebSocketHighlighterTest.upgrade(101, "before", "/chat", false);
        var headers = new ArrayList<>(received.headers());
        headers.add(header(COLOR_HEADER, " Blue "));
        when(received.headers()).thenReturn(headers);
        try (var actions = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(received);
            actions.verify(() -> ProxyRequestReceivedAction.continueWith(received));
        }
        var sent = WebSocketHighlighterTest.upgrade(101, "after", "/changed", true);
        try (var actions = mockStatic(ProxyRequestToBeSentAction.class)) {
            highlighter.handleRequestToBeSent(sent);
            actions.verify(() -> ProxyRequestToBeSentAction.continueWith(sent));
        }
        var wire = new WebSocketHighlighterTest.Wire(sent);
        websocket.handleWebSocketCreation(wire.creation);
        assertNull(wire.handler.get());
        unload(api);
    }

    @Test
    void websocketUnattributedTrafficIgnoresObsoleteColour() {
        var highlighter = new ContainerHighlighter(false);
        var api = apiWith(mock(Logging.class));
        highlighter.initialize(api);
        var websocket = webSocketHandler(api);
        var request = WebSocketHighlighterTest.upgrade(101, "key", "/chat", false);
        var headers = new ArrayList<>(request.headers());
        headers.add(header(COLOR_HEADER, "red"));
        when(request.headers()).thenReturn(headers);
        try (var actions = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(request);
        }
        var wire = new WebSocketHighlighterTest.Wire(request);
        websocket.handleWebSocketCreation(wire.creation);
        assertNull(wire.handler.get());
        unload(api);
    }

    @Test
    void unloadStopsWebSocketHandlingAndRejectsLateHandshakes() {
        var highlighter = listening("Work", "red");
        var api = apiWith(mock(Logging.class));
        highlighter.initialize(api);
        var websocket = webSocketHandler(api);
        var request = WebSocketHighlighterTest.upgrade(101, "key", "/chat", false);
        when(request.listenerInterface()).thenReturn("127.0.0.1:18080");
        var requestNotes = selfAnnotations();
        when(request.annotations()).thenReturn(requestNotes);
        try (var actions = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(request);
        }
        var wire = new WebSocketHighlighterTest.Wire(request);
        websocket.handleWebSocketCreation(wire.creation);
        WebSocketHighlighterTest.assertLabel(wire, HighlightColor.RED, "Work");
        unload(api);
        verify(wire.registration, timeout(2000)).deregister();
        var late = new WebSocketHighlighterTest.Wire(request);
        websocket.handleWebSocketCreation(late.creation);
        assertNull(late.handler.get());
    }

    private static ProxyWebSocketCreationHandler webSocketHandler(MontoyaApi api) {
        var handler = ArgumentCaptor.forClass(ProxyWebSocketCreationHandler.class);
        verify(api.proxy()).registerWebSocketCreationHandler(handler.capture());
        return handler.getValue();
    }

    @Test
    void unloadDoesNotWaitForBurpToDeregisterAWebSocketHandler() throws Exception {
        var highlighter = listening("Work", "red");
        var api = apiWith(mock(Logging.class));
        highlighter.initialize(api);
        var websocket = webSocketHandler(api);
        var request = WebSocketHighlighterTest.upgrade(101, "key", "/chat", false);
        when(request.listenerInterface()).thenReturn("127.0.0.1:18080");
        var notes = selfAnnotations();
        when(request.annotations()).thenReturn(notes);
        try (var actions = mockStatic(ProxyRequestReceivedAction.class)) {
            highlighter.handleRequestReceived(request);
        }
        var wire = new WebSocketHighlighterTest.Wire(request);
        websocket.handleWebSocketCreation(wire.creation);
        var deregistering = new java.util.concurrent.CountDownLatch(1);
        var resume = new java.util.concurrent.CountDownLatch(1);
        doAnswer(call -> {
            deregistering.countDown();
            assertTrue(resume.await(5, java.util.concurrent.TimeUnit.SECONDS));
            return null;
        }).when(wire.registration).deregister();
        var worker = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            var unloading = worker.submit(() -> unload(api));
            assertTrue(deregistering.await(3, java.util.concurrent.TimeUnit.SECONDS));
            unloading.get(1, java.util.concurrent.TimeUnit.SECONDS);
            var late = new WebSocketHighlighterTest.Wire(request);
            websocket.handleWebSocketCreation(late.creation);
            assertNull(late.handler.get());
        } finally {
            resume.countDown();
            worker.shutdownNow();
        }
    }

    private static void unload(MontoyaApi api) {
        var handler = ArgumentCaptor.forClass(ExtensionUnloadingHandler.class);
        verify(api.extension()).registerUnloadingHandler(handler.capture());
        handler.getValue().extensionUnloaded();
    }

    // ---- Helpers ----------------------------------------------------------------------------------

    private static ContainerHighlighter listening(String name, String color) {
        ContainerHighlighter highlighter = new ContainerHighlighter(false);
        highlighter.registry().replace(
                Map.of(ListenerAddress.parse("127.0.0.1:18080"),
                        new ContainerRegistry.Container("firefox-container-1", name, color)),
                Map.of());
        return highlighter;
    }

    private static HttpHeader header(String name, String value) {
        HttpHeader header = mock(HttpHeader.class);
        when(header.name()).thenReturn(name);
        when(header.value()).thenReturn(value);
        return header;
    }

    /** An {@link Annotations} mock that returns itself from every builder, so chaining is stable. */
    private static Annotations selfAnnotations() {
        Annotations annotations = mock(Annotations.class);
        when(annotations.withHighlightColor(any())).thenReturn(annotations);
        when(annotations.withNotes(anyString())).thenReturn(annotations);
        when(annotations.hasNotes()).thenReturn(false);
        return annotations;
    }

    private static HttpRequestResponse notedRequestResponse(HttpRequest request, String note) {
        Annotations annotations = mock(Annotations.class);
        when(annotations.hasNotes()).thenReturn(true);
        when(annotations.notes()).thenReturn(note);

        HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
        when(requestResponse.request()).thenReturn(request);
        when(requestResponse.annotations()).thenReturn(annotations);
        return requestResponse;
    }

    private static ContextMenuEvent contextMenuEventFor(HttpRequestResponse requestResponse) {
        MessageEditorHttpRequestResponse editor = mock(MessageEditorHttpRequestResponse.class);
        when(editor.requestResponse()).thenReturn(requestResponse);

        ContextMenuEvent event = mock(ContextMenuEvent.class);
        when(event.messageEditorRequestResponse()).thenReturn(Optional.of(editor));
        return event;
    }

    private static void clickMenuItem(ContainerHighlighter highlighter, ContextMenuEvent event) {
        List<Component> items = highlighter.provideMenuItems(event);
        assertEquals(1, items.size());

        JMenuItem item = (JMenuItem) items.get(0);
        for (ActionListener listener : item.getActionListeners()) {
            listener.actionPerformed(new ActionEvent(item, ActionEvent.ACTION_PERFORMED, ""));
        }
    }

    private static MontoyaApi apiWith(Logging logging) {
        return apiWith(logging, mock(Repeater.class));
    }

    private static MontoyaApi apiWith(Logging logging, Repeater repeater) {
        MontoyaApi api = mock(MontoyaApi.class);
        when(api.logging()).thenReturn(logging);
        when(api.extension()).thenReturn(mock(Extension.class));
        when(api.proxy()).thenReturn(mock(Proxy.class));
        when(api.repeater()).thenReturn(repeater);
        when(api.userInterface()).thenReturn(mock(UserInterface.class));
        return api;
    }
}
