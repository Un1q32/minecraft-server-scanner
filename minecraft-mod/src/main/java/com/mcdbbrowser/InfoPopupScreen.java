package com.mcdbbrowser;

import java.util.List;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;

/** Small modal used to show a long error/disconnect message in full. */
final class InfoPopupScreen extends Screen {
	private static final int MARGIN = 30;
	private static final int WHITE = 0xFFFFFFFF;
	private static final int BUTTON_WIDTH = 120;

	private final Screen parent;
	private final Component message;

	InfoPopupScreen(Screen parent, Component title, Component message) {
		super(title);
		this.parent = parent;
		this.message = message;
	}

	@Override
	protected void init() {
		this.addRenderableWidget(Button.builder(CommonComponents.GUI_OK, button -> this.onClose())
			.bounds((this.width - BUTTON_WIDTH) / 2, this.height - 40, BUTTON_WIDTH, 20)
			.build());
	}

	public void extractRenderState(GuiGraphicsExtractor graphics) {
		RenderCompat.superCall(this, InfoPopupScreen.class, "extractRenderState",
			new Class<?>[]{GuiGraphicsExtractor.class}, graphics);
		this.renderContent(graphics);
	}

	public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float a) {
		RenderCompat.superCall(this, InfoPopupScreen.class, "extractRenderState",
			new Class<?>[]{GuiGraphicsExtractor.class, int.class, int.class, float.class},
			graphics, mouseX, mouseY, a);
		this.renderContent(graphics);
	}

	private void renderContent(GuiGraphicsExtractor graphics) {
		graphics.centeredText(this.font, this.title, this.width / 2, 24, WHITE);
		int lineHeight = this.font.lineHeight + 2;
		int maxWidth = Math.max(80, this.width - 2 * MARGIN);
		List<FormattedCharSequence> lines = this.font.split(this.message, maxWidth);
		int y = 54;
		int maxY = this.height - 56;
		for (FormattedCharSequence line : lines) {
			if (y + this.font.lineHeight > maxY) {
				break;
			}
			graphics.text(this.font, line, MARGIN, y, WHITE);
			y += lineHeight;
		}
	}

	@Override
	public void onClose() {
		this.minecraft.gui.setScreen(this.parent);
	}
}
