import { createFileRoute } from "@tanstack/react-router";
import { handleUpload, type HandleUploadBody } from "@vercel/blob/client";
import { sessionUser } from "../lib/api/social-oauth";

export const Route = createFileRoute("/api/blob/upload")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        try {
          const body = await request.json() as HandleUploadBody;
          const result = await handleUpload({
            body,
            request,
            onBeforeGenerateToken: async (_pathname, _clientPayload, _multipart) => {
              const userId = await sessionUser(request);
              if (!userId) throw new Error("Sign in before uploading.");\n              if (!_pathname.startsWith("socialpilot/" + userId + "/")) throw new Error("Uploads must belong to your workspace.");\n              return {
                allowedContentTypes: ["video/mp4", "video/quicktime", "video/webm"],
                maximumSizeInBytes: 500 * 1024 * 1024,
                addRandomSuffix: true,
                tokenPayload: JSON.stringify({ userId }),
              };
            },
            onUploadCompleted: async ({ tokenPayload }) => {
              if (!tokenPayload) throw new Error("Missing upload owner.");
              const payload = JSON.parse(tokenPayload) as { userId?: string };
              if (!payload.userId) throw new Error("Invalid upload owner.");
            },
          });
          return Response.json(result);
        } catch (error) {
          return Response.json({ error: error instanceof Error ? error.message : "Upload failed." }, { status: 400 });
        }
      },
    },
  },
});
