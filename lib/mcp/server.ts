/**
 * @module
 * @mergeModuleWith mcp
 */

import path from "node:path"
import type * as types from "@modelcontextprotocol/sdk/types.js"
import * as z from "zod"
import type * as apiCore from "../api/core.ts"
import * as core from "../api/core.ts"
import type * as apiExtra from "../api/extra.ts"
import * as officeApi from "../office-api.ts"
import * as errors from "../util/errors.ts"
import * as utilLocal from "../util/local.ts"
import type * as mcp from "../util/mcp.ts"
import * as r from "../util/result.ts"
import {unionToEnum} from "../util/zod.ts"

type CallToolHandler = (req: Parameters<mcp.CallToolRequestHandler>[0]) => ReturnType<mcp.CallToolRequestHandler>

const CallToolInputSchema = z.object({
  tool: z.string().describe("The name of the tool to call."),
  input: z.looseObject({}).optional().describe("The value that corresponds to the input schema of the tool."),
})

const CallToolInputJsonSchema = z.toJSONSchema(CallToolInputSchema, {io: "input"})

const GetToolInputSchemaInputSchema = z.object({
  tool: z.string().describe("The name of the tool to get input schema for."),
})

const GetToolInputSchemaInputJsonSchema = z.toJSONSchema(GetToolInputSchemaInputSchema, {io: "input"})

const GetToolOutputSchemaInputSchema = z.object({
  tool: z.string().describe("The name of the tool to get output schema for."),
})

const GetToolOutputSchemaInputJsonSchema = z.toJSONSchema(GetToolOutputSchemaInputSchema, {io: "input"})

const ListToolsInputSchema = z.object({
  toolset: z.string().describe("The name of the toolset to list tools from."),
})

const ListToolsInputJsonSchema = z.toJSONSchema(ListToolsInputSchema, {io: "input"})

const RoomInvitationAccessSchema = z.union([
  z.literal(0).describe("None. No access to the room."),
  z.literal(2).describe("Viewer. File viewing."),
  z.literal(5).describe("Reviewer. Operations with existing files: viewing, reviewing, commenting."),
  z.literal(6).describe("Commenter. Operations with existing files: viewing, commenting."),
  z.literal(7).describe("Form filler. Form fillers can fill out forms and view only their completed/started forms within the Complete and In Process folders."),
  z.literal(9).describe("Room manager (Paid). Room managers can manage the assigned rooms, invite new users and assign roles below their level."),
  z.literal(10).describe("Editor. Operations with existing files: viewing, editing, form filling, reviewing, commenting."),
  z.literal(11).describe("Content creator. Content creators can create and edit files in the room, but can't manage users, or access settings."),
])

const CollaborationRoomInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[1],
  RoomInvitationAccessSchema._zod.def.options[5],
  RoomInvitationAccessSchema._zod.def.options[6],
  RoomInvitationAccessSchema._zod.def.options[7],
])

const CustomRoomInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[1],
  RoomInvitationAccessSchema._zod.def.options[2],
  RoomInvitationAccessSchema._zod.def.options[3],
  RoomInvitationAccessSchema._zod.def.options[5],
  RoomInvitationAccessSchema._zod.def.options[6],
  RoomInvitationAccessSchema._zod.def.options[7],
])

const PublicRoomInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[5],
  RoomInvitationAccessSchema._zod.def.options[7],
])

const VirtualDataRoomInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[1],
  RoomInvitationAccessSchema._zod.def.options[4],
  RoomInvitationAccessSchema._zod.def.options[5],
  RoomInvitationAccessSchema._zod.def.options[6],
  RoomInvitationAccessSchema._zod.def.options[7],
])

const InstructionsRoomInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[1],
  RoomInvitationAccessSchema._zod.def.options[5],
  RoomInvitationAccessSchema._zod.def.options[6],
  RoomInvitationAccessSchema._zod.def.options[7],
])

const KnowledgeRoomInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[1],
  RoomInvitationAccessSchema._zod.def.options[5],
  RoomInvitationAccessSchema._zod.def.options[7],
])

const AiAgentInvitationAccessSchema = z.union([
  z.literal(2).describe("Member. Members chat with the agent and read its skill sets and knowledge bases."),
  z.literal(9).describe("Agent manager (Paid). Agent managers also rename the agent, change its skill sets, knowledge bases and model, and invite new users."),
])

// The room manager and content creator descriptions follow the invitation
// dialog of a form space, which differs from the one of other rooms.
const FormSpaceInvitationAccessSchema = z.union([
  RoomInvitationAccessSchema._zod.def.options[4],
  z.literal(9).describe("Room manager (Paid). Room managers can manage the form space, upload forms, invite users and assign roles below their level, and have full access to the Complete and In Process folders. Only DocSpace admins and room admins can be assigned this role; users, guests, groups and people invited by email cannot."),
  z.literal(11).describe("Content creator. Content creators can upload forms to the form space and have full access to the Complete and In Process folders."),
])

const SetFormSpaceSecurityAccessSchema = z.union([
  z.literal(0).describe("None. No access to the form space."),
  ...FormSpaceInvitationAccessSchema.options,
])

// Form Filling rooms (type 1) belong to the Forms app since ONLYOFFICE Apps
// 4.0 and are handled by the forms toolset.
const RoomsRoomTypeSchema = z.union([
  core.RoomTypeSchema._zod.def.options[1],
  core.RoomTypeSchema._zod.def.options[2],
  core.RoomTypeSchema._zod.def.options[3],
  core.RoomTypeSchema._zod.def.options[4],
])

const RoomsSearchAreaSchema = z.union([
  z.literal("Active").describe("The rooms in use, except private rooms."),
  z.literal("Archive").describe("The archived rooms, including archived form spaces."),
  z.literal("Any").describe("All rooms in use and archived, including form spaces and legacy AI agents."),
  z.literal("RecentByLinks").describe("The rooms recently opened by links."),
  z.literal("Templates").describe("The room templates."),
])

const GetRoomsFolderFiltersSchema = core.GetRoomsFolderFiltersSchema.extend({
  type: z.array(unionToEnum(RoomsRoomTypeSchema, "The filter by room type.")).optional(),
  searchArea: unionToEnum(RoomsSearchAreaSchema, "The section to list rooms from. Defaults to Active.").optional(),
})

const FormsSearchAreaSchema = z.union([
  z.literal("Forms").describe("The form spaces."),
  z.literal("FormTemplates").describe("The form space templates."),
])

const GetFormsFolderFiltersSchema = core.GetRoomsFolderFiltersSchema.omit({type: true}).extend({
  searchArea: unionToEnum(FormsSearchAreaSchema, "The section to list from. Defaults to Forms.").optional(),
})

const ArchiveRoomInputSchema = z.object({
  roomId: z.number().describe("The ID of the room to archive."),
})

const ArchiveRoomInputJsonSchema = z.toJSONSchema(ArchiveRoomInputSchema, {io: "input"})

const CopyBatchItemsInputSchema = z.object({
  folderIds: z.
  // The Windsurf Editor is experiencing an issue parsing the following type.
  // array(z.union([z.number(), z.string()])).
    array(z.unknown()).
    optional().
    describe("The IDs of the folders to copy."),
  fileIds: z.
  // The Windsurf Editor is experiencing an issue parsing the following type.
  // array(z.union([z.number(), z.string()])).
    array(z.unknown()).
    optional().
    describe("The IDs of the files to copy."),
  destFolderId: z.
  // The Windsurf Editor is experiencing an issue parsing the following type.
  // union([z.number(), z.string()]).
    unknown().
    optional().
    describe("The ID of the destination folder to copy the items to."),
})

const CopyBatchItemsInputJsonSchema = z.toJSONSchema(CopyBatchItemsInputSchema, {io: "input"})

const CreateFolderInputSchema = z.object({
  parentId: z.number().describe("The ID of the room or folder to create the folder in."),
  title: z.string().describe("The title of the folder to create."),
  filters: core.CreateFolderFiltersSchema.describe("The filters to apply to the folder creation. Use them to reduce the size of the response."),
})

const CreateFolderInputJsonSchema = z.toJSONSchema(CreateFolderInputSchema, {io: "input"})

const CreateFolderOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The created folder information."),
})

const CreateFolderOutputJsonSchema = z.toJSONSchema(CreateFolderOutputSchema)

const CreateRoomInputSchema = z.object({
  title: z.string().describe("The title of the room to create."),
  roomType: unionToEnum(RoomsRoomTypeSchema, "The type of the room to create.").optional().default(6),
  filters: core.CreateRoomFiltersSchema.describe("The filters to apply to the room creation."),
})

const CreateRoomInputJsonSchema = z.toJSONSchema(CreateRoomInputSchema, {io: "input"})

const CreateRoomOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The contents of the created room."),
})

const CreateRoomOutputJsonSchema = z.toJSONSchema(CreateRoomOutputSchema)

const DeleteFileInputSchema = z.object({
  fileId: z.number().describe("The ID of the file to delete."),
})

const DeleteFileInputJsonSchema = z.toJSONSchema(DeleteFileInputSchema, {io: "input"})

const DeleteFolderInputSchema = z.object({
  folderId: z.number().describe("The ID of the folder to delete."),
})

const DeleteFolderInputJsonSchema = z.toJSONSchema(DeleteFolderInputSchema, {io: "input"})

const downloadTextDefaultLimit = 100_000
const downloadTextMaxLimit = 500_000

// The files in these formats are already plain text, so they are downloaded as
// they are, while the files in other formats are converted to plain text first.
// The conversion would drop the markup, such as the frontmatter of a skill.
const plainTextExts = new Set([".txt", ".csv", ".md", ".markdown", ".json", ".xml", ".yaml", ".yml"])

const DownloadFileAsTextInputSchema = z.object({
  fileId: z.number().describe("The ID of the file to download as text."),
  offset: z.number().int().min(0).optional().describe("The character offset to start reading from. Defaults to 0."),
  limit: z.number().int().min(1).max(downloadTextMaxLimit).optional().describe(`The maximum number of characters to return. Defaults to ${downloadTextDefaultLimit}. If the text is truncated, the response ends with a note on how to read the rest.`),
})

const DownloadFileAsTextInputJsonSchema = z.toJSONSchema(DownloadFileAsTextInputSchema, {io: "input"})

const GetAllPeopleInputSchema = z.object({
  filters: core.GetFullByFilterFiltersSchema.describe("The filters to apply to the list of people. Use them to reduce the size of the response."),
})

const GetAllPeopleInputJsonSchema = z.toJSONSchema(GetAllPeopleInputSchema, {io: "input"})

const GetAllPeopleOutputSchema = core.SuccessApiResponseSchema.extend({
  response: z.array(core.EmployeeDtoSchema),
})

const GetAllPeopleOutputJsonSchema = z.toJSONSchema(GetAllPeopleOutputSchema)

const GetFileInfoInputSchema = z.object({
  fileId: z.number().describe("The ID of the file to get info for."),
  filters: core.GetFileInfoFiltersSchema.describe("The filters to apply to the file info. Use them to reduce the size of the response."),
})

const GetFileInfoInputJsonSchema = z.toJSONSchema(GetFileInfoInputSchema, {io: "input"})

const GetFileInfoOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FileDtoSchema.describe("The file information."),
})

const GetFileInfoOutputJsonSchema = z.toJSONSchema(GetFileInfoOutputSchema)

const GetFolderContentInputSchema = z.object({
  folderId: z.number().describe("The ID of the folder to get."),
  filters: core.GetFolderFiltersSchema.describe("The filters to apply to the contents of the folder. Use them to reduce the size of the response."),
})

const GetFolderContentInputJsonSchema = z.toJSONSchema(GetFolderContentInputSchema, {io: "input"})

const GetFolderContentOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The contents of the folder."),
})

const GetFolderContentOutputJsonSchema = z.toJSONSchema(GetFolderContentOutputSchema)

const GetFolderInfoInputSchema = z.object({
  folderId: z.number().describe("The ID of the folder to get info for."),
  filters: core.GetFolderInfoFiltersSchema.describe("The filters to apply to the folder info. Use them to reduce the size of the response."),
})

const GetFolderInfoInputJsonSchema = z.toJSONSchema(GetFolderInfoInputSchema, {io: "input"})

const GetFolderInfoOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The folder information."),
})

const GetFolderInfoOutputJsonSchema = z.toJSONSchema(GetFolderInfoOutputSchema)

const GetMyFolderInputSchema = z.object({
  filters: core.GetMyFolderFiltersSchema.describe("The filters to apply to the 'Files' folder (formerly 'My Documents'). Use them to reduce the size of the response."),
})

const GetMyFolderInputJsonSchema = z.toJSONSchema(GetMyFolderInputSchema, {io: "input"})

const GetMyFolderOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The contents of the 'Files' folder (formerly 'My Documents')."),
})

const GetMyFolderOutputJsonSchema = z.toJSONSchema(GetMyFolderOutputSchema)

const GetOfficeApiReferenceInputSchema = z.object({
  editor: z.enum(officeApi.editors).describe("The editor whose API to look up: document, spreadsheet, presentation, form for the form fields of a document or a PDF form, or pdf."),
  query: z.string().optional().describe("Words to look for in the names and descriptions of classes, methods and enumerations, such as \"watermark\" or \"table border\". Use it to find out what to get with class and method."),
  class: z.string().optional().describe("The name of a class or an enumeration to get, such as ApiParagraph or Drawing. Without method, returns the description of the class and the list of its methods."),
  method: z.string().optional().describe("The name of a method of the class to get, such as AddText. Returns its syntax, parameters, return value and an example."),
})

const GetOfficeApiReferenceInputJsonSchema = z.toJSONSchema(GetOfficeApiReferenceInputSchema, {io: "input"})

const GetRoomAccessLevelsInputSchema = z.object({
  roomId: z.number().describe("The ID of the room to get the invitation access for."),
})

const GetRoomAccessLevelsInputJsonSchema = z.toJSONSchema(GetRoomAccessLevelsInputSchema, {io: "input"})

const GetRoomInfoInputSchema = z.object({
  roomId: z.number().describe("The ID of the room to get info for."),
  filters: core.GetRoomInfoFiltersSchema.describe("The filters to apply to the room info."),
})

const GetRoomInfoInputJsonSchema = z.toJSONSchema(GetRoomInfoInputSchema, {io: "input"})

const GetRoomInfoOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The room information."),
})

const GetRoomInfoOutputJsonSchema = z.toJSONSchema(GetRoomInfoOutputSchema)

const GetRoomSecurityInfoInputSchema = z.object({
  roomId: z.number().describe("The ID of the room to get a list of users with their access level for."),
  filters: core.GetRoomSecurityFiltersSchema.describe("The filters to apply to the room security info."),
})

const GetRoomSecurityInfoInputJsonSchema = z.toJSONSchema(GetRoomSecurityInfoInputSchema, {io: "input"})

const GetRoomSecurityInfoOutputSchema = core.SuccessApiResponseSchema.extend({
  response: z.array(core.FileShareDtoSchema).describe("The room security information."),
})

const GetRoomSecurityInfoOutputJsonSchema = z.toJSONSchema(GetRoomSecurityInfoOutputSchema)

const GetRoomsFolderInputSchema = z.object({
  filters: GetRoomsFolderFiltersSchema.describe("The filters to apply to the rooms folder."),
})

const GetRoomsFolderInputJsonSchema = z.toJSONSchema(GetRoomsFolderInputSchema, {io: "input"})

const GetRoomsFolderOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The contents of the rooms folder."),
})

const GetRoomsFolderOutputJsonSchema = z.toJSONSchema(GetRoomsFolderOutputSchema)

const CreateFormSpaceInputSchema = z.object({
  title: z.string().describe("The title of the form space to create."),
  saveFormAsXLSX: z.boolean().optional().describe("Whether to also collect the results of filled forms into an XLSX spreadsheet in the form space. Defaults to true."),
  filters: core.CreateRoomFiltersSchema.describe("The filters to apply to the form space creation."),
})

const CreateFormSpaceInputJsonSchema = z.toJSONSchema(CreateFormSpaceInputSchema, {io: "input"})

const CreateFormSpaceOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The contents of the created form space."),
})

const CreateFormSpaceOutputJsonSchema = z.toJSONSchema(CreateFormSpaceOutputSchema)

const GetFormSpaceInfoInputSchema = z.object({
  formSpaceId: z.number().describe("The ID of the form space to get info for."),
  filters: core.GetRoomInfoFiltersSchema.describe("The filters to apply to the form space info."),
})

const GetFormSpaceInfoInputJsonSchema = z.toJSONSchema(GetFormSpaceInfoInputSchema, {io: "input"})

const GetFormSpaceInfoOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The form space information."),
})

const GetFormSpaceInfoOutputJsonSchema = z.toJSONSchema(GetFormSpaceInfoOutputSchema)

const GetFormSpaceSecurityInfoInputSchema = z.object({
  formSpaceId: z.number().describe("The ID of the form space to get a list of users with their access level for."),
  filters: core.GetRoomSecurityFiltersSchema.describe("The filters to apply to the form space security info."),
})

const GetFormSpaceSecurityInfoInputJsonSchema = z.toJSONSchema(GetFormSpaceSecurityInfoInputSchema, {io: "input"})

const GetFormSpaceSecurityInfoOutputSchema = core.SuccessApiResponseSchema.extend({
  response: z.array(core.FileShareDtoSchema).describe("The form space security information."),
})

const GetFormSpaceSecurityInfoOutputJsonSchema = z.toJSONSchema(GetFormSpaceSecurityInfoOutputSchema)

const GetFormsFolderInputSchema = z.object({
  filters: GetFormsFolderFiltersSchema.describe("The filters to apply to the list of form spaces."),
})

const GetFormsFolderInputJsonSchema = z.toJSONSchema(GetFormsFolderInputSchema, {io: "input"})

const GetFormsFolderOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The form spaces of the Forms app."),
})

const GetFormsFolderOutputJsonSchema = z.toJSONSchema(GetFormsFolderOutputSchema)

const SetFormSpaceSecurityInputSchema = z.object({
  formSpaceId: z.
    number().
    describe("The ID of the form space to invite or remove users from."),
  invitations: z.
    array(
      z.
        object({
          id: z.
            string().
            optional().
            describe("The ID of the user to invite or remove. Mutually exclusive with User Email."),
          email: z.
            string().
            optional().
            describe("The email of the user to invite or remove. Mutually exclusive with User ID."),
          access: unionToEnum(SetFormSpaceSecurityAccessSchema, "The access level to grant to the user. Use None to remove the user.").
            optional(),
        }).
        describe("The invitation or removal of a user. Must contain either User ID or User Email.").
        refine(
          (o) => o.id !== undefined || o.email !== undefined,
          {
            message: "Either User ID or User Email must be provided.",
            path: ["id", "email"],
          },
        ),
    ).
    describe("The invitations or removals to perform."),
  notify: z.
    boolean().
    optional().
    describe("Whether to notify the user."),
  message: z.
    string().
    optional().
    describe("The message to use for the invitation."),
  culture: z.
    string().
    optional().
    describe("The language of the invitation email, as a portal culture name such as en-US. If omitted, each email is sent in the language of its recipient."),
  filters: core.SetRoomSecurityFiltersSchema.describe("The filters to apply to the form space security info."),
})

const SetFormSpaceSecurityInputJsonSchema = z.toJSONSchema(SetFormSpaceSecurityInputSchema, {io: "input"})

const SetFormSpaceSecurityOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.RoomSecurityDtoSchema.describe("The form space security information after the operation."),
})

const SetFormSpaceSecurityOutputJsonSchema = z.toJSONSchema(SetFormSpaceSecurityOutputSchema)

const UpdateFormSpaceInputSchema = z.object({
  formSpaceId: z.number().describe("The ID of the form space to update."),
  title: z.string().optional().describe("The new title of the form space to set."),
  saveFormAsXLSX: z.boolean().optional().describe("Whether to also collect the results of filled forms into an XLSX spreadsheet in the form space."),
  filters: core.UpdateRoomFiltersSchema.describe("The filters to apply to the form space update."),
})

const UpdateFormSpaceInputJsonSchema = z.toJSONSchema(UpdateFormSpaceInputSchema, {io: "input"})

const UpdateFormSpaceOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The updated form space information."),
})

const UpdateFormSpaceOutputJsonSchema = z.toJSONSchema(UpdateFormSpaceOutputSchema)

const MoveBatchItemsInputSchema = z.object({
  folderIds: z.
  // The Windsurf Editor is experiencing an issue parsing the following type.
  // array(z.union([z.number(), z.string()])).
    array(z.unknown()).
    optional().
    describe("The IDs of the folders to move items to."),
  fileIds: z.
  // The Windsurf Editor is experiencing an issue parsing the following type.
  // array(z.union([z.number(), z.string()])).
    array(z.unknown()).
    optional().
    describe("The IDs of the files to move."),
  destFolderId: z.
  // The Windsurf Editor is experiencing an issue parsing the following type.
  // union([z.number(), z.string()]).
    unknown().
    optional().
    describe("The ID of the destination folder to move the items to."),
})

const MoveBatchItemsInputJsonSchema = z.toJSONSchema(MoveBatchItemsInputSchema, {io: "input"})

const RenameFolderInputSchema = z.object({
  folderId: z.number().describe("The ID of the folder to rename."),
  title: z.string().describe("The new title of the folder to set."),
  filters: core.RenameFolderFiltersSchema.describe("The filters to apply to the folder renaming. Use them to reduce the size of the response."),
})

const RenameFolderInputJsonSchema = z.toJSONSchema(RenameFolderInputSchema, {io: "input"})

const RenameFolderOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The renamed folder information."),
})

const RenameFolderOutputJsonSchema = z.toJSONSchema(RenameFolderOutputSchema)

// The saved files come from the operation status, which the shared poller
// requests for all operations at once, so the fields are picked here instead
// of being passed to the server.
const RunBuilderScriptFileFieldSchema = z.union([
  ...core.FileDtoFieldSchema.options,
  z.literal("version").describe("The file version."),
  z.literal("webUrl").describe("The Web URL link to the file."),
  z.literal("viewUrl").describe("The URL link to download the file."),
  z.literal("contentLength").describe("The content length of the file."),
])

const RunBuilderScriptInputSchema = z.object({
  script: z.string().describe([
    "The ONLYOFFICE Document Builder script to run, written in JavaScript against the Office JavaScript API (Api.GetDocument(), Api.CreateParagraph() and so on).",
    "Start it with builder.CreateFile(\"docx\") to make a new document (or \"xlsx\", \"pptx\", \"pdf\"), or with builder.OpenFile(\"<file ID>\") to open a portal file by its ID; addresses and http or https URLs are refused.",
    "Save each result with builder.SaveFile(\"<format>\", \"<name with extension>\") and finish with builder.CloseFile().",
    "Every builder.* call has to be on its own line; a script that puts them on one line saves nothing.",
    "OpenFile and SaveFile may be called at most 20 times each.",
    "Take the signatures of the methods it calls from the get_office_api_reference tool, not from memory: parameters change between versions, and an error raised by the script is reported without details.",
  ].join(" ")),
  folderId: z.number().optional().describe("The ID of the folder to save the produced files that are not listed in outputs to. Required when the script creates a file instead of opening one; otherwise the files are saved to the folder of the opened file."),
  outputs: z.
    record(
      z.string(),
      z.object({
        fileId: z.number().optional().describe("The ID of the file to store the result in as a new version. The result has to be in the format of that file. Do not combine with folderId and title."),
        folderId: z.number().optional().describe("The ID of the folder to save the result to as a new file."),
        title: z.string().optional().describe("The title of the new file, when it has to differ from the name passed to SaveFile. Only with folderId."),
      }).
        refine(
          (o) => (o.fileId === undefined) !== (o.folderId === undefined),
          {
            message: "Exactly one of fileId and folderId must be provided.",
          },
        ).
        refine(
          (o) => o.title === undefined || o.folderId !== undefined,
          {
            message: "Title can only be provided with folderId.",
            path: ["title"],
          },
        ),
    ).
    optional().
    describe("Destinations of the produced files, keyed by the name passed to builder.SaveFile. Each entry names exactly one of fileId and folderId."),
  argument: z.
    record(z.string(), z.unknown()).
    optional().
    describe("Values the script reads through the global Argument object, such as Argument.title. Must not contain http or https URLs."),
  filters: z.
    object({
      fields: z.array(unionToEnum(RunBuilderScriptFileFieldSchema, "The fields of the saved files to include in the response.")),
    }).
    optional().
    default({fields: ["id", "title", "version", "webUrl", "folderId"]}).
    describe("The filters to apply to the saved files. Without them, each file has only its id, title, version, webUrl and folderId."),
})

const RunBuilderScriptInputJsonSchema = z.toJSONSchema(RunBuilderScriptInputSchema, {io: "input"})

const RunBuilderScriptOutputSchema = z.object({
  files: z.
    array(
      core.FileDtoSchema.extend({
        version: z.number().optional().describe("The file version."),
        webUrl: z.string().optional().describe("The Web URL link to the file."),
        viewUrl: z.string().optional().describe("The URL link to download the file."),
        contentLength: z.string().optional().describe("The content length of the file."),
      }),
    ).
    describe("The files saved by the script, with only the fields asked for in filters."),
})

const RunBuilderScriptOutputJsonSchema = z.toJSONSchema(RunBuilderScriptOutputSchema)

const SetRoomSecurityInputSchema = z.object({
  roomId: z.
    number().
    describe("The ID of the room to invite or remove users from."),
  invitations: z.
    array(
      z.
        object({
          id: z.
            string().
            optional().
            describe("The ID of the user to invite or remove. Mutually exclusive with User Email."),
          email: z.
            string().
            optional().
            describe("The email of the user to invite or remove. Mutually exclusive with User ID."),
          access: unionToEnum(RoomInvitationAccessSchema, "The access level to grant to the user. May vary depending on the type of room.").
            optional(),
        }).
        describe("The invitation or removal of a user. Must contain either User ID or User Email.").
        refine(
          (o) => o.id !== undefined || o.email !== undefined,
          {
            message: "Either User ID or User Email must be provided.",
            path: ["id", "email"],
          },
        ),
    ).
    describe("The invitations or removals to perform."),
  notify: z.
    boolean().
    optional().
    describe("Whether to notify the user."),
  message: z.
    string().
    optional().
    describe("The message to use for the invitation."),
  culture: z.
    string().
    optional().
    describe("The language of the invitation email, as a portal culture name such as en-US. If omitted, each email is sent in the language of its recipient."),
  filters: core.SetRoomSecurityFiltersSchema.describe("The filters to apply to the room security info."),
})

const SetRoomSecurityInputJsonSchema = z.toJSONSchema(SetRoomSecurityInputSchema, {io: "input"})

const SetRoomSecurityOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.RoomSecurityDtoSchema.describe("The room security information after the operation."),
})

const SetRoomSecurityOutputJsonSchema = z.toJSONSchema(SetRoomSecurityOutputSchema)

const UpdateFileInputSchema = z.object({
  fileId: z.number().describe("The ID of the file to update."),
  title: z.string().describe("The new title of the file to set."),
})

const UpdateFileInputJsonSchema = z.toJSONSchema(UpdateFileInputSchema, {io: "input"})

const UpdateFileOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FileDtoSchema.describe("The updated file information."),
})

const UpdateFileOutputJsonSchema = z.toJSONSchema(UpdateFileOutputSchema)

const UpdateRoomInputSchema = z.object({
  roomId: z.number().describe("The ID of the room to update."),
  title: z.string().optional().describe("The new title of the room to set."),
  filters: core.UpdateRoomFiltersSchema.describe("The filters to apply to the room update."),
})

const UpdateRoomInputJsonSchema = z.toJSONSchema(UpdateRoomInputSchema, {io: "input"})

const UpdateRoomOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The updated room information."),
})

const UpdateRoomOutputJsonSchema = z.toJSONSchema(UpdateRoomOutputSchema)

const UploadFileInputSchema = z.object({
  parentId: z.number().describe("The ID of the room or folder to upload the file to."),
  filename: z.string().describe("The file name with an extension to upload."),
  content: z.string().describe("The content of the file to upload."),
  overwrite: z.boolean().optional().describe("Whether to save the content as a new version of the file with the same name in the room or folder, keeping its ID, such as to change a skill. The former versions stay in the version history. A file that the user cannot edit, such as a file in a knowledge base, is not overwritten: delete it and upload it again instead. When false or omitted, the file is uploaded as a new file and gets a new name if the name is taken."),
})

const UploadFileInputJsonSchema = z.toJSONSchema(UploadFileInputSchema, {io: "input"})

const UploadedFileSchema = z.looseObject({
  id: z.number().optional(),
  title: z.string().optional(),
  version: z.number().optional(),
})

const portalTitleMaxLength = 170

/**
 * Makes the title that the portal stores a file under, the way the portal does
 * it before an upload: trims the spaces, truncates the title keeping the
 * extension, and replaces the characters that a title cannot hold. The portal
 * replaces each half of a surrogate pair, so do not use the u flag.
 *
 * {@link https://github.com/ONLYOFFICE/DocSpace-server/blob/v4.1.0-server/products/ASC.Files/Core/Helpers/Global.cs/#L219 | ONLYOFFICE Apps Reference}
 */
function portalFileTitle(s: string): string {
  let t = s.trim()

  if (t.length > portalTitleMaxLength) {
    const p = t.lastIndexOf(".")
    if (p > portalTitleMaxLength - 20) {
      t = t.slice(0, portalTitleMaxLength - (t.length - p)) + t.slice(p)
    } else {
      t = t.slice(0, portalTitleMaxLength)
    }
  }

  return t.replace(/[\t*+:"<>?|\\/\uD800-\uDFFF]/g, "_")
}

const aiAgentIdDescription = "The ID of the agent (AI project, roomType 12)."

const AiAgentSourcesInputSchema = z.object({
  roomId: z.number().describe(aiAgentIdDescription),
  roomIds: z.array(z.number()).min(1).max(40).describe("The IDs of the skill sets and knowledge bases."),
})

const AiAgentSourcesInputJsonSchema = z.toJSONSchema(AiAgentSourcesInputSchema, {io: "input"})

const CreateAiRoomInputSchema = z.object({
  title: z.string().trim().min(1).max(170).describe("The title of the room to create."),
  roomType: unionToEnum(core.AiRoomTypeSchema, "The type of the AI room to create: an agent, a skill set or a knowledge base."),
  tags: z.array(z.string()).optional().describe("The tags of the room."),
  color: z.string().regex(/^[0-9a-fA-F]{6}$/).optional().describe("The color of the room logo, a hex code of six digits without #, such as 7757D9."),
  filters: core.CreateRoomFiltersSchema.describe("The filters to apply to the room creation."),
})

const CreateAiRoomInputJsonSchema = z.toJSONSchema(CreateAiRoomInputSchema, {io: "input"})

const CreateAiRoomOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderDtoSchema.describe("The created room."),
})

const CreateAiRoomOutputJsonSchema = z.toJSONSchema(CreateAiRoomOutputSchema)

const DeleteAiRoomInputSchema = z.object({
  roomId: z.number().describe("The ID of the agent, skill set or knowledge base to delete."),
})

const DeleteAiRoomInputJsonSchema = z.toJSONSchema(DeleteAiRoomInputSchema, {io: "input"})

const GetAiConfigOutputSchema = z.object({
  aiReady: z.boolean().describe("Specifies if AI is enabled and configured on the portal. AI rooms are available only when it is true."),
  vectorizationEnabled: z.boolean().describe("Specifies if vectorization is enabled. Knowledge bases can be created and filled only when it is true."),
})

const GetAiConfigOutputJsonSchema = z.toJSONSchema(GetAiConfigOutputSchema)

const GetAiProfilesOutputSchema = z.object({
  profiles: z.array(z.object({
    id: z.string().describe("The profile ID to pass to set_ai_agent_model."),
    name: z.string().describe("The profile name."),
    providerType: z.string().describe("The provider of the model."),
    modelId: z.string().describe("The model ID at the provider."),
    tools: z.boolean().describe("Specifies if the model can call tools."),
    vision: z.boolean().describe("Specifies if the model can read images."),
  })).describe("The chat model profiles of the portal."),
})

const GetAiProfilesOutputJsonSchema = z.toJSONSchema(GetAiProfilesOutputSchema)

const GetAiAgentModelInputSchema = z.object({
  roomId: z.number().describe(aiAgentIdDescription),
})

const GetAiAgentModelInputJsonSchema = z.toJSONSchema(GetAiAgentModelInputSchema, {io: "input"})

const GetAiAgentModelOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.AiProjectModelDtoSchema.describe("The chat model of the agent."),
})

const GetAiAgentModelOutputJsonSchema = z.toJSONSchema(GetAiAgentModelOutputSchema)

const ResponseEnvelopeSchema = z.looseObject({})

const GetAiAgentSourcesInputSchema = z.object({
  roomId: z.number().describe(aiAgentIdDescription),
})

const GetAiAgentSourcesInputJsonSchema = z.toJSONSchema(GetAiAgentSourcesInputSchema, {io: "input"})

const GetAiAgentSourcesOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.AiProjectSourcesDtoSchema.describe("The skill sets and knowledge bases of the agent."),
})

const GetAiAgentSourcesOutputJsonSchema = z.toJSONSchema(GetAiAgentSourcesOutputSchema)

const GetAiRoomsFolderInputSchema = z.object({
  filters: core.GetAiRoomsFolderFiltersSchema.describe("The filters to apply to the AI rooms section."),
})

const GetAiRoomsFolderInputJsonSchema = z.toJSONSchema(GetAiRoomsFolderInputSchema, {io: "input"})

const GetAiRoomsFolderOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.FolderContentDtoSchema.describe("The contents of the AI rooms section."),
})

const GetAiRoomsFolderOutputJsonSchema = z.toJSONSchema(GetAiRoomsFolderOutputSchema)

const GetAiSkillsInputSchema = z.object({
  roomId: z.number().describe("The ID of the skill set or the agent."),
})

const GetAiSkillsInputJsonSchema = z.toJSONSchema(GetAiSkillsInputSchema, {io: "input"})

const GetAiSkillsOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.AiSkillsDtoSchema.describe("The skill sets with their skills."),
})

const GetAiSkillsOutputJsonSchema = z.toJSONSchema(GetAiSkillsOutputSchema)

const GetAiSourceAgentsInputSchema = z.object({
  roomId: z.number().describe("The ID of the skill set or knowledge base."),
  filters: core.GetAiRoomProjectsFiltersSchema.describe("The filters to apply to the list of agents."),
})

const GetAiSourceAgentsInputJsonSchema = z.toJSONSchema(GetAiSourceAgentsInputSchema, {io: "input"})

const GetAiSourceAgentsOutputSchema = core.SuccessApiResponseSchema.extend({
  response: z.array(core.AiRoomProjectDtoSchema).describe("The agents that use the room and that the user may read."),
})

const GetAiSourceAgentsOutputJsonSchema = z.toJSONSchema(GetAiSourceAgentsOutputSchema)

const RetryVectorizationInputSchema = z.object({
  fileIds: z.array(z.number()).min(1).describe("The IDs of the files in a knowledge base to vectorize again."),
})

const RetryVectorizationInputJsonSchema = z.toJSONSchema(RetryVectorizationInputSchema, {io: "input"})

const SetAiAgentModelInputSchema = z.object({
  roomId: z.number().describe(aiAgentIdDescription),
  profileId: z.uuid().describe("The ID of a chat model profile from get_ai_profiles."),
})

const SetAiAgentModelInputJsonSchema = z.toJSONSchema(SetAiAgentModelInputSchema, {io: "input"})

const SetAiAgentModelOutputSchema = core.SuccessApiResponseSchema.extend({
  response: core.AiProjectModelDtoSchema.describe("The chat model of the agent."),
})

const SetAiAgentModelOutputJsonSchema = z.toJSONSchema(SetAiAgentModelOutputSchema)

const PrepareLocalUploadInputSchema = z.object({})

const PrepareLocalUploadInputJsonSchema = z.toJSONSchema(PrepareLocalUploadInputSchema, {io: "input"})

const PrepareLocalUploadOutputSchema = z.object({
  fileId: z.string().describe("The ID to pass to upload_local_file."),
  path: z.string().describe("The absolute path to save the file to, exactly as it is, without adding an extension."),
})

const PrepareLocalUploadOutputJsonSchema = z.toJSONSchema(PrepareLocalUploadOutputSchema)

const UploadLocalFileInputSchema = z.object({
  parentId: z.number().describe("The ID of the room or folder to upload the file to."),
  fileId: z.string().describe("The file ID returned by prepare_local_upload. The file must be saved to the path returned with it first."),
  filename: z.string().min(1).describe("The file name with an extension to give the uploaded file."),
})

const UploadLocalFileInputJsonSchema = z.toJSONSchema(UploadLocalFileInputSchema, {io: "input"})

// todo: remove export
export const metaTools = [
  {
    name: "list_toolsets",
    title: "List Toolsets",
    description: "This is a meta tool for listing available toolsets. Toolset is a set of available tools.",
    inputSchema: z.toJSONSchema(z.object({}), {io: "input"}),
    annotations: {
      title: "List Toolsets",
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "list_tools",
    title: "List Tools",
    description: "This is a meta tool for listing available tools of a specific toolset. The list of available toolsets can be obtained using the list_toolsets meta tool.",
    inputSchema: ListToolsInputJsonSchema,
    annotations: {
      title: "List Tools",
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "get_tool_input_schema",
    title: "Get Tool Input Schema",
    description: "This is a meta tool for getting an input schema for a specific tool. The list of available tools can be obtained using the list_tools meta tool.",
    inputSchema: GetToolInputSchemaInputJsonSchema,
    annotations: {
      title: "Get Tool Input Schema",
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "get_tool_output_schema",
    title: "Get Tool Output Schema",
    description: "This is a meta tool for getting an output schema for a specific tool. The list of available tools can be obtained using the list_tools meta tool.",
    inputSchema: GetToolOutputSchemaInputJsonSchema,
    annotations: {
      title: "Get Tool Output Schema",
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "call_tool",
    title: "Call Tool",
    description: "This is a meta tool for calling a tool. The list of available tools can be obtained using the list_tools meta tool. The input schema can be obtained using the get_tool_input_schema meta tool.",
    inputSchema: CallToolInputJsonSchema,
    annotations: {
      title: "Call Tool",
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: true,
    },
  },
] as mcp.Tool[]

// todo: remove export
export const regularToolsets = [
  {
    name: "files",
    description: "Operations for working with files.",
    tools: [
      {
        name: "delete_file",
        title: "Delete File",
        description: "Delete a file.",
        inputSchema: DeleteFileInputJsonSchema,
        annotations: {
          title: "Delete File",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "get_file_info",
        title: "Get File Info",
        description: "Get file information.",
        inputSchema: GetFileInfoInputJsonSchema,
        outputSchema: GetFileInfoOutputJsonSchema,
        annotations: {
          title: "Get File Info",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "update_file",
        title: "Update File",
        description: "Rename a file by setting a new title. The file content is not changed.",
        inputSchema: UpdateFileInputJsonSchema,
        outputSchema: UpdateFileOutputJsonSchema,
        annotations: {
          title: "Update File",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "copy_batch_items",
        title: "Copy Items",
        description: "Copy to a folder.",
        inputSchema: CopyBatchItemsInputJsonSchema,
        annotations: {
          title: "Copy Items",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "move_batch_items",
        title: "Move Items",
        description: "Move to a folder.",
        inputSchema: MoveBatchItemsInputJsonSchema,
        annotations: {
          title: "Move Items",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "download_file_as_text",
        title: "Download File as Text",
        description: "Download a file as text. Text, CSV, Markdown, JSON, XML and YAML files are returned as they are, with their markup, such as the frontmatter of a skill. Documents, spreadsheets, presentations and PDF files are converted to plain text, so their formatting, images and embedded objects are lost.",
        inputSchema: DownloadFileAsTextInputJsonSchema,
        annotations: {
          title: "Download File as Text",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "upload_file",
        title: "Upload File",
        description: "Upload a file. To change the content of a file, such as a skill, upload it with the same name and overwrite set to true.",
        inputSchema: UploadFileInputJsonSchema,
        annotations: {
          title: "Upload File",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "prepare_local_upload",
        title: "Prepare Local Upload",
        description: "Reserve a local file path for one upload_local_file call. Save the file to the returned path exactly as it is, without adding an extension, then pass the returned fileId and the file name to upload_local_file. Call it before every upload: each path is used once. All paths are in the same directory.",
        inputSchema: PrepareLocalUploadInputJsonSchema,
        outputSchema: PrepareLocalUploadOutputJsonSchema,
        annotations: {
          title: "Prepare Local Upload",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "upload_local_file",
        title: "Upload Local File",
        description: "Upload a file of any format, including binary, saved to the path that prepare_local_upload returned, under the given file name. The local file is removed once it is uploaded.",
        inputSchema: UploadLocalFileInputJsonSchema,
        annotations: {
          title: "Upload Local File",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_office_api_reference",
        title: "Get Office API Reference",
        description: "Look up the Office JavaScript API that run_builder_script scripts are written against. Use it before every run_builder_script call to check the methods the script uses, since the API changes between versions and remembered signatures may be outdated. Without class and query, returns an overview of the editor API with the list of its classes and enumerations; with query, finds classes, methods and enumerations; with class, returns the methods of a class or the values of an enumeration; with class and method, returns the syntax, parameters and an example of a method. The reference is read from api.onlyoffice.com.",
        inputSchema: GetOfficeApiReferenceInputJsonSchema,
        annotations: {
          title: "Get Office API Reference",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: true,
        },
      },
      {
        name: "run_builder_script",
        title: "Run Builder Script",
        description: "Run an ONLYOFFICE Document Builder script to create or edit documents, spreadsheets, presentations or PDFs, and wait for it to finish. The Office JavaScript API changes between versions (since 9.4.0, for example, Api.CreateTable takes rows before columns), so do not write the script from memory: look up every class and method it uses with the get_office_api_reference tool first. Returns the saved files in the files field; a file may get a different title than the name passed to builder.SaveFile when the folder already has a file with that name.",
        inputSchema: RunBuilderScriptInputJsonSchema,
        outputSchema: RunBuilderScriptOutputJsonSchema,
        annotations: {
          title: "Run Builder Script",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
    ],
  },
  {
    name: "folders",
    description: "Operations for working with folders, including the 'Files' section (formerly 'My Documents').",
    tools: [
      {
        name: "create_folder",
        title: "Create Folder",
        description: "Create a folder.",
        inputSchema: CreateFolderInputJsonSchema,
        outputSchema: CreateFolderOutputJsonSchema,
        annotations: {
          title: "Create Folder",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "delete_folder",
        title: "Delete Folder",
        description: "Delete a folder.",
        inputSchema: DeleteFolderInputJsonSchema,
        annotations: {
          title: "Delete Folder",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "get_folder_content",
        title: "Get Folder Content",
        description: "Get content of a folder.",
        inputSchema: GetFolderContentInputJsonSchema,
        outputSchema: GetFolderContentOutputJsonSchema,
        annotations: {
          title: "Get Folder Content",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_folder_info",
        title: "Get Folder Info",
        description: "Get folder information.",
        inputSchema: GetFolderInfoInputJsonSchema,
        outputSchema: GetFolderInfoOutputJsonSchema,
        annotations: {
          title: "Get Folder Info",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "rename_folder",
        title: "Rename Folder",
        description: "Rename a folder.",
        inputSchema: RenameFolderInputJsonSchema,
        outputSchema: RenameFolderOutputJsonSchema,
        annotations: {
          title: "Rename Folder",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "get_my_folder",
        title: "Get Files Folder",
        description: "Get the 'Files' folder (formerly 'My Documents').",
        inputSchema: GetMyFolderInputJsonSchema,
        outputSchema: GetMyFolderOutputJsonSchema,
        annotations: {
          title: "Get Files Folder",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
    ],
  },
  {
    name: "rooms",
    description: "Operations for working with rooms of the Rooms app.",
    tools: [
      {
        name: "create_room",
        title: "Create Room",
        description: "Create a room.",
        inputSchema: CreateRoomInputJsonSchema,
        outputSchema: CreateRoomOutputJsonSchema,
        annotations: {
          title: "Create Room",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: true,
        },
      },
      {
        name: "get_room_info",
        title: "Get Room Info",
        description: "Get room information.",
        inputSchema: GetRoomInfoInputJsonSchema,
        outputSchema: GetRoomInfoOutputJsonSchema,
        annotations: {
          title: "Get Room Info",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "update_room",
        title: "Update Room",
        description: "Rename a room by setting a new title. Only the title can be changed; use set_room_security to change access rights and archive_room to archive the room.",
        inputSchema: UpdateRoomInputJsonSchema,
        outputSchema: UpdateRoomOutputJsonSchema,
        annotations: {
          title: "Update Room",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "archive_room",
        title: "Archive Room",
        description: "Archive a room. AI rooms cannot be archived; delete them with delete_ai_room.",
        inputSchema: ArchiveRoomInputJsonSchema,
        annotations: {
          title: "Archive Room",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "set_room_security",
        title: "Set Room Access",
        description: "Invite or remove users from a room. A user removed from an agent (AI project) also loses their chats with it, including their files, permanently.",
        inputSchema: SetRoomSecurityInputJsonSchema,
        outputSchema: SetRoomSecurityOutputJsonSchema,
        annotations: {
          title: "Set Room Access",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: true,
        },
      },
      {
        name: "get_room_security_info",
        title: "Get Room Access Info",
        description: "Get a list of users with their access levels to a room.",
        inputSchema: GetRoomSecurityInfoInputJsonSchema,
        outputSchema: GetRoomSecurityInfoOutputJsonSchema,
        annotations: {
          title: "Get Room Access Info",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_rooms_folder",
        title: "Get Rooms Folder",
        description: "Get the 'Rooms' folder.",
        inputSchema: GetRoomsFolderInputJsonSchema,
        outputSchema: GetRoomsFolderOutputJsonSchema,
        annotations: {
          title: "Get Rooms Folder",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_room_types",
        title: "Get Room Types",
        description: "Get a list of available room types.",
        inputSchema: z.toJSONSchema(z.object({}), {io: "input"}),
        annotations: {
          title: "Get Room Types",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_room_access_levels",
        title: "Get Room Access Levels",
        description: "Get a list of available room invitation access levels.",
        inputSchema: GetRoomAccessLevelsInputJsonSchema,
        annotations: {
          title: "Get Room Access Levels",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
    ],
  },
  {
    name: "forms",
    description: "Operations for working with form spaces of the Forms app (formerly Form Filling rooms), where people fill out PDF forms and their responses are collected.",
    tools: [
      {
        name: "create_form_space",
        title: "Create Form Space",
        description: "Create a form space in the Forms app.",
        inputSchema: CreateFormSpaceInputJsonSchema,
        outputSchema: CreateFormSpaceOutputJsonSchema,
        annotations: {
          title: "Create Form Space",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: true,
        },
      },
      {
        name: "get_form_space_info",
        title: "Get Form Space Info",
        description: "Get form space information.",
        inputSchema: GetFormSpaceInfoInputJsonSchema,
        outputSchema: GetFormSpaceInfoOutputJsonSchema,
        annotations: {
          title: "Get Form Space Info",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "update_form_space",
        title: "Update Form Space",
        description: "Rename a form space or change whether it collects the results of filled forms into an XLSX spreadsheet. Use set_form_space_security to change access rights.",
        inputSchema: UpdateFormSpaceInputJsonSchema,
        outputSchema: UpdateFormSpaceOutputJsonSchema,
        annotations: {
          title: "Update Form Space",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "set_form_space_security",
        title: "Set Form Space Access",
        description: "Invite or remove users from a form space.",
        inputSchema: SetFormSpaceSecurityInputJsonSchema,
        outputSchema: SetFormSpaceSecurityOutputJsonSchema,
        annotations: {
          title: "Set Form Space Access",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: true,
        },
      },
      {
        name: "get_form_space_security_info",
        title: "Get Form Space Access Info",
        description: "Get a list of users with their access levels to a form space.",
        inputSchema: GetFormSpaceSecurityInfoInputJsonSchema,
        outputSchema: GetFormSpaceSecurityInfoOutputJsonSchema,
        annotations: {
          title: "Get Form Space Access Info",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_forms_folder",
        title: "Get Forms Folder",
        description: "Get the form spaces or the form space templates of the Forms app.",
        inputSchema: GetFormsFolderInputJsonSchema,
        outputSchema: GetFormsFolderOutputJsonSchema,
        annotations: {
          title: "Get Forms Folder",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
    ],
  },
  {
    name: "ai_rooms",
    description: "Operations for working with AI rooms, which the portal shows in the AI Chat section: agents (AI projects) that bring a chat model, skill sets and knowledge bases together and are shared with a team, skill sets (Instructions rooms) with skills, and knowledge bases (Knowledge rooms) with files for retrieval. Requires ONLYOFFICE Apps 4.1 or later with AI enabled on the portal.",
    tools: [
      {
        name: "get_ai_config",
        title: "Get AI Config",
        description: "Get whether AI and vectorization are enabled on the portal. Call it before working with AI rooms: when aiReady is false, the other AI room tools are refused, and when vectorizationEnabled is false, knowledge bases cannot be created or filled.",
        inputSchema: z.toJSONSchema(z.object({}), {io: "input"}),
        outputSchema: GetAiConfigOutputJsonSchema,
        annotations: {
          title: "Get AI Config",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_ai_rooms_folder",
        title: "Get AI Rooms Folder",
        description: "Get the agents, skill sets and knowledge bases of the AI Chat section, without its chats. These rooms are not listed by get_rooms_folder. For a skill set or a knowledge base, linkedProjectsCount tells how many agents use it.",
        inputSchema: GetAiRoomsFolderInputJsonSchema,
        outputSchema: GetAiRoomsFolderOutputJsonSchema,
        annotations: {
          title: "Get AI Rooms Folder",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "create_ai_room",
        title: "Create AI Room",
        description: "Create an agent, a skill set or a knowledge base. A skill set (Instructions room, roomType 10) holds skills: Markdown files uploaded with upload_file into the room itself, each starting with a YAML frontmatter between two --- lines with name (lowercase letters, digits and single hyphens, up to 64 characters) and description (up to 1024 characters); a skill set holds up to 100 skills. A knowledge base (Knowledge room, roomType 11) holds files that are vectorized for retrieval, such as txt, md, docx, xlsx, pptx and pdf up to 30 MB: upload text with upload_file or copy documents into it with copy_batch_items; it can be created and filled only while vectorization is enabled. An agent (AI project, roomType 12) holds no files: add skill sets and knowledge bases to it with link_ai_agent_sources, choose its chat model with set_ai_agent_model and invite the team with set_room_security.",
        inputSchema: CreateAiRoomInputJsonSchema,
        outputSchema: CreateAiRoomOutputJsonSchema,
        annotations: {
          title: "Create AI Room",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "delete_ai_room",
        title: "Delete AI Room",
        description: "Delete an agent, a skill set or a knowledge base with all its files. The deletion is permanent: the room does not go to the trash, and AI rooms cannot be archived. A deleted skill set or knowledge base is removed from the agents that use it, which get_ai_source_agents lists. Rooms of other types are refused.",
        inputSchema: DeleteAiRoomInputJsonSchema,
        annotations: {
          title: "Delete AI Room",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "get_ai_agent_sources",
        title: "Get AI Agent Sources",
        description: "Get the skill sets and knowledge bases of an agent.",
        inputSchema: GetAiAgentSourcesInputJsonSchema,
        outputSchema: GetAiAgentSourcesOutputJsonSchema,
        annotations: {
          title: "Get AI Agent Sources",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "link_ai_agent_sources",
        title: "Link AI Agent Sources",
        description: "Add skill sets and knowledge bases to an agent. Every member of the agent gets read access to them. An agent uses up to 20 rooms of each type; rooms already added are skipped. Adding needs the right to edit the agent and each room.",
        inputSchema: AiAgentSourcesInputJsonSchema,
        annotations: {
          title: "Link AI Agent Sources",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "unlink_ai_agent_sources",
        title: "Unlink AI Agent Sources",
        description: "Remove skill sets and knowledge bases from an agent. The members of the agent who are not members of a room lose access to it. Rooms that the agent does not use are ignored.",
        inputSchema: AiAgentSourcesInputJsonSchema,
        annotations: {
          title: "Unlink AI Agent Sources",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "get_ai_source_agents",
        title: "Get AI Source Agents",
        description: "Get the agents that use a skill set or a knowledge base, sorted by title. Only the agents the user may read are listed, so the list can be shorter than the linkedProjectsCount of the room.",
        inputSchema: GetAiSourceAgentsInputJsonSchema,
        outputSchema: GetAiSourceAgentsOutputJsonSchema,
        annotations: {
          title: "Get AI Source Agents",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_ai_agent_model",
        title: "Get AI Agent Model",
        description: "Get the chat model of an agent. A null profileId means that the agent uses the default model of the portal.",
        inputSchema: GetAiAgentModelInputJsonSchema,
        outputSchema: GetAiAgentModelOutputJsonSchema,
        annotations: {
          title: "Get AI Agent Model",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "set_ai_agent_model",
        title: "Set AI Agent Model",
        description: "Set the chat model of an agent to a profile from get_ai_profiles. The model can be replaced but not reset to the default model of the portal.",
        inputSchema: SetAiAgentModelInputJsonSchema,
        outputSchema: SetAiAgentModelOutputJsonSchema,
        annotations: {
          title: "Set AI Agent Model",
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: false,
        },
      },
      {
        name: "get_ai_profiles",
        title: "Get AI Profiles",
        description: "Get the chat model profiles of the portal that an agent can use.",
        inputSchema: z.toJSONSchema(z.object({}), {io: "input"}),
        outputSchema: GetAiProfilesOutputJsonSchema,
        annotations: {
          title: "Get AI Profiles",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "get_ai_skills",
        title: "Get AI Skills",
        description: "Get the skills of a skill set, or of all skill sets of an agent. A skill ID is the ID of its Markdown file, which get_file_info and download_file_as_text accept.",
        inputSchema: GetAiSkillsInputJsonSchema,
        outputSchema: GetAiSkillsOutputJsonSchema,
        annotations: {
          title: "Get AI Skills",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
      {
        name: "retry_vectorization",
        title: "Retry Vectorization",
        description: "Vectorize files of a knowledge base again, such as files whose vectorizationStatus is 2 (failed). Only room managers can do it, and only for files whose security.Vectorization is true. Files that are already vectorized or being vectorized are skipped without an error. Check the progress with the vectorizationStatus field of get_file_info.",
        inputSchema: RetryVectorizationInputJsonSchema,
        annotations: {
          title: "Retry Vectorization",
          readOnlyHint: false,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
    ],
  },
  {
    name: "people",
    description: "Operations for working with users.",
    tools: [
      {
        name: "get_all_people",
        title: "Get All People",
        description: "Get all people.",
        inputSchema: GetAllPeopleInputJsonSchema,
        outputSchema: GetAllPeopleOutputJsonSchema,
        annotations: {
          title: "Get All People",
          readOnlyHint: true,
          destructiveHint: false,
          openWorldHint: false,
        },
      },
    ],
  },
] as mcp.Toolset[]

const regularTools = (() => {
  const a: mcp.Tool[] = []

  for (const t of regularToolsets) {
    a.push(...t.tools)
  }

  return a
})()

export type ServerConfig = {
  dynamic: boolean
  tools: string[]
  elicitation: ServerElicitation
  progress: ServerProgress
  client: apiCore.Client
  resolver: apiExtra.Resolver
  uploader: apiExtra.Uploader
  fileOperationCaller: apiExtra.FileOperationCaller
  officeApiReference: officeApi.Reference
  localDirectory: utilLocal.LocalDirectoryConfig
}

export type ServerElicitation = {
  form(m: string, s: mcp.ElicitationFormRequestedSchema): Promise<r.Result<types.ElicitResult, Error>>
}

export type ServerProgress = {
  notify(p: number, m: string): Promise<void>
}

export type ServerFileOperationCaller = {
  call(fn: apiExtra.FileOperationFn): Promise<apiExtra.FileOperationIter>
}

export class Server {
  private callMetaToolHandlers: Record<string, CallToolHandler | undefined> = {
    call_tool: this.handleCallTool.bind(this),
    get_tool_input_schema: this.handleGetToolInputSchema.bind(this),
    get_tool_output_schema: this.handleGetToolOutputSchema.bind(this),
    list_tools: this.handleListTools.bind(this),
    list_toolsets: this.handleListToolsets.bind(this),
  }

  private callRegularToolHandlers: Record<string, CallToolHandler | undefined> = {
    archive_room: this.handleArchiveRoom.bind(this),
    copy_batch_items: this.handleCopyBatchItems.bind(this),
    create_ai_room: this.handleCreateAiRoom.bind(this),
    create_folder: this.handleCreateFolder.bind(this),
    create_form_space: this.handleCreateFormSpace.bind(this),
    create_room: this.handleCreateRoom.bind(this),
    delete_ai_room: this.handleDeleteAiRoom.bind(this),
    delete_file: this.handleDeleteFile.bind(this),
    delete_folder: this.handleDeleteFolder.bind(this),
    download_file_as_text: this.handleDownloadFileAsText.bind(this),
    get_ai_config: this.handleGetAiConfig.bind(this),
    get_ai_profiles: this.handleGetAiProfiles.bind(this),
    get_ai_agent_model: this.handleGetAiAgentModel.bind(this),
    get_ai_agent_sources: this.handleGetAiAgentSources.bind(this),
    get_ai_rooms_folder: this.handleGetAiRoomsFolder.bind(this),
    get_ai_skills: this.handleGetAiSkills.bind(this),
    get_ai_source_agents: this.handleGetAiSourceAgents.bind(this),
    get_all_people: this.handleGetAllPeople.bind(this),
    get_file_info: this.handleGetFileInfo.bind(this),
    get_folder_content: this.handleGetFolderContent.bind(this),
    get_folder_info: this.handleGetFolderInfo.bind(this),
    get_form_space_info: this.handleGetFormSpaceInfo.bind(this),
    get_form_space_security_info: this.handleGetFormSpaceSecurityInfo.bind(this),
    get_forms_folder: this.handleGetFormsFolder.bind(this),
    get_my_folder: this.handleGetMyFolder.bind(this),
    get_office_api_reference: this.handleGetOfficeApiReference.bind(this),
    get_room_access_levels: this.handleGetRoomAccessLevels.bind(this),
    get_room_info: this.handleGetRoomInfo.bind(this),
    get_room_security_info: this.handleGetRoomSecurityInfo.bind(this),
    get_room_types: this.handleGetRoomTypes.bind(this),
    get_rooms_folder: this.handleGetRoomsFolder.bind(this),
    link_ai_agent_sources: this.handleLinkAiAgentSources.bind(this),
    move_batch_items: this.handleMoveBatchItems.bind(this),
    prepare_local_upload: this.handlePrepareLocalUpload.bind(this),
    rename_folder: this.handleRenameFolder.bind(this),
    retry_vectorization: this.handleRetryVectorization.bind(this),
    run_builder_script: this.handleRunBuilderScript.bind(this),
    set_ai_agent_model: this.handleSetAiAgentModel.bind(this),
    set_form_space_security: this.handleSetFormSpaceSecurity.bind(this),
    set_room_security: this.handleSetRoomSecurity.bind(this),
    unlink_ai_agent_sources: this.handleUnlinkAiAgentSources.bind(this),
    update_file: this.handleUpdateFile.bind(this),
    update_form_space: this.handleUpdateFormSpace.bind(this),
    update_room: this.handleUpdateRoom.bind(this),
    upload_file: this.handleUploadFile.bind(this),
    upload_local_file: this.handleUploadLocalFile.bind(this),
  }

  private dynamic: boolean
  private regularToolsets: mcp.Toolset[] = []
  private regularTools: mcp.Tool[] = []

  private elicitation: ServerElicitation
  private client: apiCore.Client
  private resolver: apiExtra.Resolver
  private uploader: apiExtra.Uploader
  private fileOperationCaller: apiExtra.FileOperationCaller
  private officeApiReference: officeApi.Reference
  private localDirectory: utilLocal.LocalDirectory

  constructor(config: ServerConfig) {
    this.dynamic = config.dynamic

    for (const x of regularToolsets) {
      const y: mcp.Toolset = {
        name: x.name,
        description: x.description,
        tools: [],
      }

      for (const a of x.tools) {
        if (!config.localDirectory.path && localTools.includes(a.name)) {
          continue
        }

        for (const b of config.tools) {
          if (a.name === b) {
            y.tools.push(a)
            break
          }
        }
      }

      if (y.tools.length !== 0) {
        this.regularToolsets.push(y)
        this.regularTools.push(...y.tools)
      }
    }

    for (const x of Object.keys(this.callRegularToolHandlers)) {
      let f = false

      for (const y of this.regularTools) {
        if (x === y.name) {
          f = true
          break
        }
      }

      if (!f) {
        delete this.callRegularToolHandlers[x]
      }
    }

    this.elicitation = config.elicitation
    this.client = config.client
    this.resolver = config.resolver
    this.uploader = config.uploader
    this.fileOperationCaller = config.fileOperationCaller
    this.officeApiReference = config.officeApiReference
    this.localDirectory = new utilLocal.LocalDirectory(config.localDirectory)
  }

  router(): mcp.Router {
    const r: mcp.Router = {
      capabilities: {
        tools: {},
      },
      handlers: {},
    }

    if (this.dynamic) {
      r.handlers["tools/call"] = this.handleMetaCallTool.bind(this)
      r.handlers["tools/list"] = this.handleMetaListTools.bind(this)
    } else {
      r.handlers["tools/call"] = this.handleRegularCallTool.bind(this)
      r.handlers["tools/list"] = this.handleRegularListTools.bind(this)
    }

    r.handlers["tools/call"] = ((h) => {
      return async(...args) => {
        try {
          return await h(...args)
        } catch (err) {
          if (err instanceof Error) {
            return fromError(err)
          }
          return fromError(new Error("Non-Error thrown", {cause: err}))
        }
      }
    })(r.handlers["tools/call"])

    return r
  }

  private async handleMetaCallTool(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const h = this.callMetaToolHandlers[req.params.name]
    if (!h) {
      return fromError(new Error(`Tool ${req.params.name} not found`))
    }
    return await h(req)
  }

  private async handleRegularCallTool(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const h = this.callRegularToolHandlers[req.params.name]
    if (!h) {
      return fromError(new Error(`Tool ${req.params.name} not found`))
    }
    return await h(req)
  }

  private handleMetaListTools(): types.ListToolsResult {
    return {
      tools: metaTools,
    }
  }

  private handleRegularListTools(): types.ListToolsResult {
    return {
      tools: this.regularTools,
    }
  }

  private async handleCallTool(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = CallToolInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    req = {
      ...req,
      params: {
        ...req.params,
      },
    }

    req.params.name = pr.data.tool
    req.params.arguments = pr.data.input

    return await this.handleRegularCallTool(req)
  }

  private handleGetToolInputSchema(req: types.CallToolRequest): types.CallToolResult {
    const pr = GetToolInputSchemaInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    let i: mcp.ToolInputSchema | undefined

    for (const x of this.regularToolsets) {
      for (const y of x.tools) {
        if (y.name === pr.data.tool) {
          i = y.inputSchema
          break
        }
      }

      if (i) {
        break
      }
    }

    if (!i) {
      return fromError(new Error(`Tool '${pr.data.tool}' not found.`))
    }

    return fromObject(i)
  }

  private handleGetToolOutputSchema(req: types.CallToolRequest): types.CallToolResult {
    const pr = GetToolInputSchemaInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    let o: mcp.ToolOutputSchema | undefined

    for (const x of this.regularToolsets) {
      for (const y of x.tools) {
        if (y.name === pr.data.tool) {
          o = y.outputSchema
          break
        }
      }

      if (o) {
        break
      }
    }

    if (!o) {
      return fromError(new Error(`Tool '${pr.data.tool}' not found.`))
    }

    return fromObject(o)
  }

  private handleListTools(req: types.CallToolRequest): types.CallToolResult {
    const pr = ListToolsInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    let s: mcp.Toolset | undefined

    for (const t of this.regularToolsets) {
      if (t.name === pr.data.toolset) {
        s = t
        break
      }
    }

    if (!s) {
      return fromError(new Error(`Toolset '${pr.data.toolset}' not found.`))
    }

    const summaries: mcp.ToolSummary[] = []

    for (const t of s.tools) {
      const s: mcp.ToolSummary = {
        name: t.name,
        description: t.description,
      }
      summaries.push(s)
    }

    if (summaries.length === 0) {
      return fromError(new Error(`No tools found for toolset '${pr.data.toolset}'.`))
    }

    return fromObject(summaries)
  }

  private handleListToolsets(): types.CallToolResult {
    const summaries: mcp.ToolSummary[] = []

    for (const t of this.regularToolsets) {
      const s: mcp.ToolSummary = {
        name: t.name,
        description: t.description,
      }
      summaries.push(s)
    }

    if (summaries.length === 0) {
      return fromError(new Error("No toolsets found."))
    }

    return fromObject(summaries)
  }

  private async handleArchiveRoom(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = ArchiveRoomInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const ar = await this.client.files.archiveRoom(pr.data.roomId, {})
    if (ar.err) {
      const err = new Error("Archiving room.", {cause: ar.err})

      // The portal refuses to archive an AI room with a bare 403, the same as
      // for a user who lacks the rights, so tell the two apart by the room type.
      if (responseStatus(ar.err) === 403) {
        const gr = await this.client.files.getRoomInfo(pr.data.roomId)
        if (!gr.err) {
          const [gd] = gr.v
          const n = gd.roomType === undefined ? undefined : aiRoomTypeNames[gd.roomType]
          if (n) {
            const h = `Room ${pr.data.roomId} is ${n}, and AI rooms cannot be archived. To remove it, use delete_ai_room, which deletes the room permanently without moving it to the trash, so confirm it with the user first.`
            return fromError(new AggregateError([err, new Error(h)]))
          }
        }
      }

      return fromError(err)
    }

    const [ad] = ar.v

    const rr = await this.resolver.resolve(ad)
    if (rr.err) {
      return fromError(new Error("Resolving archive room operations.", {cause: rr.err}))
    }

    return fromString("Room archived.")
  }

  private async handleCopyBatchItems(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = CopyBatchItemsInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const co: core.CopyBatchItemsOptions = {
      // @ts-expect-error See the type above for the reason.
      folderIds: pr.data.folderIds,
      // @ts-expect-error See the type above for the reason.
      fileIds: pr.data.fileIds,
      // @ts-expect-error See the type above for the reason.
      destFolderId: pr.data.destFolderId,
      conflictResolveType: 2,
      deleteAfter: false,
    }

    const cr = await this.client.files.copyBatchItems(co)
    if (cr.err) {
      return fromError(new Error("Copying batch items.", {cause: cr.err}))
    }

    const [cd] = cr.v

    const rr = await this.resolver.resolve(...cd)
    if (rr.err) {
      return fromError(new Error("Resolving copy batch items operations.", {cause: rr.err}))
    }

    return fromString("Batch items copied.")
  }

  private async handleCreateFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = CreateFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const co: core.CreateFolderOptions = {
      title: pr.data.title,
    }

    const cr = await this.client.files.createFolder(pr.data.parentId, co, pr.data.filters)
    if (cr.err) {
      return fromError(new Error("Creating folder.", {cause: cr.err}))
    }

    const [, res] = cr.v

    return await fromResponse(res, CreateFolderOutputJsonSchema)
  }

  private async handleCreateFormSpace(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = CreateFormSpaceInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const co: core.CreateRoomOptions = {
      title: pr.data.title,
      roomType: 1,
      saveFormAsXLSX: pr.data.saveFormAsXLSX,
    }

    const cr = await this.client.files.createRoom(co, pr.data.filters)
    if (cr.err) {
      return fromError(new Error("Creating form space.", {cause: cr.err}))
    }

    const [, res] = cr.v

    return await fromResponse(res, CreateFormSpaceOutputJsonSchema)
  }

  private async handleCreateRoom(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = CreateRoomInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const co: core.CreateRoomOptions = {
      title: pr.data.title,
      roomType: pr.data.roomType,
    }

    const cr = await this.client.files.createRoom(co, pr.data.filters)
    if (cr.err) {
      return fromError(new Error("Creating room.", {cause: cr.err}))
    }

    const [, res] = cr.v

    return await fromResponse(res, CreateRoomOutputJsonSchema)
  }

  private async handleDeleteFile(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = DeleteFileInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const tr = await this.client.files.getTrashFolder()
    if (tr.err) {
      return fromError(new Error("Getting trash folder.", {cause: tr.err}))
    }

    const [td] = tr.v

    if (!td.current) {
      return fromError(new Error("Trash folder is not defined."))
    }

    if (!td.current.id) {
      return fromError(new Error("Trash folder ID is not defined."))
    }

    const fr = await this.client.files.getFileInfo(pr.data.fileId)
    if (fr.err) {
      return fromError(new Error("Getting file info.", {cause: fr.err}))
    }

    const [gd] = fr.v

    if (!gd.folderId) {
      return fromError(new Error("File folder ID is not defined."))
    }

    if (gd.folderId === td.current.id) {
      return fromString("File is already in the trash folder.")
    }

    const dp: core.DeleteFileOptions = {
      deleteAfter: false,
      immediately: false,
    }

    const dr = await this.client.files.deleteFile(pr.data.fileId, dp)
    if (dr.err) {
      return fromError(new Error("Deleting file.", {cause: dr.err}))
    }

    const [dd] = dr.v

    const rr = await this.resolver.resolve(...dd)
    if (rr.err) {
      return fromError(new Error("Resolving delete file operations.", {cause: rr.err}))
    }

    return fromString("File deleted.")
  }

  private async handleDeleteFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = DeleteFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const dp: core.DeleteFolderOptions = {
      deleteAfter: false,
      immediately: false,
    }

    const dr = await this.client.files.deleteFolder(pr.data.folderId, dp)
    if (dr.err) {
      return fromError(new Error("Deleting folder.", {cause: dr.err}))
    }

    const [dd] = dr.v

    const rr = await this.resolver.resolve(...dd)
    if (rr.err) {
      return fromError(new Error("Resolving delete folder operations.", {cause: rr.err}))
    }

    return fromString("Folder deleted.")
  }

  private async handleDownloadFileAsText(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = DownloadFileAsTextInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const ir = await this.client.files.getFileInfo(pr.data.fileId)
    if (ir.err) {
      return fromError(new Error("Getting file info.", {cause: ir.err}))
    }

    const [id] = ir.v

    if (!id.fileExst) {
      return fromError(new Error("File extension is not defined."))
    }

    let tx: string

    if (plainTextExts.has(id.fileExst.toLowerCase())) {
      const dr = await this.downloadPlainText(pr.data.fileId)
      if (dr.err) {
        return fromError(dr.err)
      }
      tx = dr.v
    } else {
      const dr = await this.downloadConvertedText(pr.data.fileId, id.fileExst)
      if (dr.err) {
        return fromError(dr.err)
      }
      tx = dr.v
    }

    const of = pr.data.offset ?? 0
    const li = pr.data.limit ?? downloadTextDefaultLimit
    const en = of + li

    if (of === 0 && tx.length <= li) {
      return fromString(tx)
    }

    if (of >= tx.length) {
      return fromError(new Error(`Offset ${of} is out of range, the text has ${tx.length} characters.`))
    }

    const ch = tx.slice(of, en)

    if (en >= tx.length) {
      return fromString(ch)
    }

    return fromString(`${ch}\n\n[Truncated: showing ${ch.length} characters starting at offset ${of} of ${tx.length} in total. To read the rest, call this tool again with offset=${en}.]`)
  }

  /**
   * Downloads a file in a plain text format as it is, so the markup, such as
   * the frontmatter of a skill, is kept.
   */
  private async downloadPlainText(fileId: number): Promise<r.Result<string, Error>> {
    const dr = await this.client.files.downloadFile(fileId)
    if (dr.err) {
      return r.error(new Error("Downloading file.", {cause: dr.err}))
    }

    const tt = await r.safeAsync(dr.v.response.text.bind(dr.v.response))
    if (tt.err) {
      return r.error(new Error("Converting response to text.", {cause: tt.err}))
    }

    return r.ok(tt.v)
  }

  /**
   * Converts a document, a spreadsheet, a presentation or a PDF file to plain
   * text on the portal and downloads the result.
   */
  private async downloadConvertedText(fileId: number, fileExst: string): Promise<r.Result<string, Error>> {
    const sr = await this.client.files.getFilesSettings()
    if (sr.err) {
      return r.error(new Error("Getting files settings.", {cause: sr.err}))
    }

    const [sd] = sr.v

    if (!sd.extsConvertible) {
      return r.error(new Error("Convertible file extensions are not defined."))
    }

    const fr = sd.extsConvertible[fileExst]

    if (!fr) {
      return r.error(new Error(`File extension ${fileExst} is not convertible.`))
    }

    let ex: string | undefined

    for (const e of fr) {
      if (e === ".csv" || e === ".txt") {
        ex = e
        break
      }
    }

    if (!ex) {
      return r.error(new Error(`No convertible extension found for ${fileExst}.`))
    }

    const bo: core.BulkDownloadOptions = {
      fileConvertIds: [{key: fileId, value: ex}],
    }

    const br = await this.client.files.bulkDownload(bo)
    if (br.err) {
      return r.error(new Error("Making bulk download.", {cause: br.err}))
    }

    const [bd] = br.v

    const rr = await this.resolver.resolve(...bd)
    if (rr.err) {
      return r.error(new Error("Resolving bulk download operations.", {cause: rr.err}))
    }

    if (rr.v.operations.length === 0) {
      return r.error(new Error("No resolved operations."))
    }

    if (rr.v.operations.length > 1) {
      return r.error(new Error(`Expected 1 resolved operation, got ${rr.v.operations.length}.`))
    }

    const [rd] = rr.v.operations

    if (rd.url === undefined) {
      return r.error(new Error("Resolved operation has no URL."))
    }

    const dr = this.client.createRequest("GET", rd.url)
    if (dr.err) {
      return r.error(new Error("Creating download request.", {cause: dr.err}))
    }

    const hr = r.safeSync(dr.v.headers.set.bind(dr.v.headers), "Accept", "text/plain")
    if (hr.err) {
      return r.error(new Error("Setting header.", {cause: hr.err}))
    }

    const tr = await this.client.bareFetch(dr.v)
    if (tr.err) {
      return r.error(new Error("Downloading file.", {cause: tr.err}))
    }

    const tt = await r.safeAsync(tr.v.text.bind(tr.v))
    if (tt.err) {
      return r.error(new Error("Converting response to text.", {cause: tt.err}))
    }

    return r.ok(tt.v)
  }

  private async handleGetAllPeople(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetAllPeopleInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.people.getFullByFilter(pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting people.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetAllPeopleOutputJsonSchema)
  }

  private async handleGetFileInfo(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetFileInfoInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getFileInfo(pr.data.fileId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting file info.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetFileInfoOutputJsonSchema)
  }

  private async handleGetFolderContent(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetFolderContentInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getFolder(pr.data.folderId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting folder.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetFolderContentOutputJsonSchema)
  }

  private async handleGetFolderInfo(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetFolderInfoInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getFolderInfo(pr.data.folderId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting folder info.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetFolderInfoOutputJsonSchema)
  }

  private async handleGetMyFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetMyFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getMyFolder(pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting my folder.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetMyFolderOutputJsonSchema)
  }

  private async handleGetOfficeApiReference(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetOfficeApiReferenceInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    if (pr.data.method !== undefined && pr.data.class === undefined) {
      return fromError(new Error("The method has to be given together with its class."))
    }

    const ir = await this.officeApiReference.index(pr.data.editor)
    if (ir.err) {
      return fromError(new Error("Getting reference index.", {cause: ir.err}))
    }

    const a = ir.v

    if (pr.data.class !== undefined) {
      let n = pr.data.class
      let k: officeApi.ReferenceEntryKind[] = ["class", "enumeration"]

      if (pr.data.method !== undefined) {
        n = `${pr.data.class}.${pr.data.method}`
        k = ["method"]
      }

      const en = officeApi.findEntry(a, n, k)

      if (!en) {
        return fromError(new Error(officeApi.notFoundMessage(a, pr.data.editor, pr.data.class, pr.data.method)))
      }

      const pg = await this.officeApiReference.page(en)
      if (pg.err) {
        return fromError(new Error("Getting reference page.", {cause: pg.err}))
      }

      return fromString(pg.v)
    }

    if (pr.data.query !== undefined) {
      const f = officeApi.searchEntries(a, pr.data.query)

      if (f.length === 0) {
        return fromString(`Nothing in the ${pr.data.editor} API matches "${pr.data.query}". Try other words, or call the tool without query for the list of classes.`)
      }

      const m = 50
      let t = ""

      for (const e of f.slice(0, m)) {
        t += `- ${e.name} (${e.kind}): ${e.description}\n`
      }

      if (f.length > m) {
        t += `\n${f.length - m} more matches are not shown; add words to the query to narrow it.\n`
      }

      return fromString(t.trim())
    }

    const ov = a.find((e) => e.kind === "overview")

    let t = ""

    if (ov) {
      const pg = await this.officeApiReference.page(ov)
      if (pg.err) {
        return fromError(new Error("Getting reference overview.", {cause: pg.err}))
      }

      t += `${pg.v}\n\n`
    }

    t += "## Classes\n\n"

    for (const e of a) {
      if (e.kind === "class") {
        t += `- ${e.name}: ${e.description}\n`
      }
    }

    t += "\n## Enumerations\n\n"

    const en: string[] = []

    for (const e of a) {
      if (e.kind === "enumeration") {
        en.push(e.name)
      }
    }

    t += `${en.join(", ")}\n\n`
    t += "Pass class to get the methods of a class or the values of an enumeration, class and method to get a method, and query to search."

    return fromString(t)
  }

  private async handleGetFormSpaceInfo(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetFormSpaceInfoInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomInfo(pr.data.formSpaceId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting form space info.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetFormSpaceInfoOutputJsonSchema)
  }

  private async handleGetFormSpaceSecurityInfo(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetFormSpaceSecurityInfoInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomSecurityInfo(pr.data.formSpaceId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting form space security info.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetFormSpaceSecurityInfoOutputJsonSchema)
  }

  private async handleGetFormsFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetFormsFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomsFolder({...pr.data.filters, searchArea: pr.data.filters.searchArea ?? "Forms"})
    if (gr.err) {
      return fromError(new Error("Getting forms folder.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetFormsFolderOutputJsonSchema)
  }

  private async handleGetRoomAccessLevels(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetRoomAccessLevelsInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomInfo(pr.data.roomId)
    if (gr.err) {
      return fromError(new Error("Getting room info.", {cause: gr.err}))
    }

    const [gd] = gr.v

    if (!gd.roomType) {
      return fromError(new Error("Room type is not defined."))
    }

    let sh: z.ZodType | undefined

    switch (gd.roomType) {
    case 1:
      sh = FormSpaceInvitationAccessSchema
      break
    case 2:
      sh = CollaborationRoomInvitationAccessSchema
      break
    case 5:
      sh = CustomRoomInvitationAccessSchema
      break
    case 6:
      sh = PublicRoomInvitationAccessSchema
      break
    case 8:
      sh = VirtualDataRoomInvitationAccessSchema
      break
    case 10:
      sh = InstructionsRoomInvitationAccessSchema
      break
    case 11:
      sh = KnowledgeRoomInvitationAccessSchema
      break
    case 12:
      sh = AiAgentInvitationAccessSchema
      break
    default:
      sh = RoomInvitationAccessSchema
      break
    }

    return fromObject(z.toJSONSchema(sh))
  }

  private async handleGetRoomInfo(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetRoomInfoInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomInfo(pr.data.roomId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting room info.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetRoomInfoOutputJsonSchema)
  }

  private async handleGetRoomSecurityInfo(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetRoomSecurityInfoInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomSecurityInfo(pr.data.roomId, pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting room security info.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetRoomSecurityInfoOutputJsonSchema)
  }

  private handleGetRoomTypes(): types.CallToolResult {
    return fromObject(z.toJSONSchema(RoomsRoomTypeSchema))
  }

  private async handleGetRoomsFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetRoomsFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomsFolder(pr.data.filters)
    if (gr.err) {
      return fromError(new Error("Getting rooms folder.", {cause: gr.err}))
    }

    const [, res] = gr.v

    return await fromResponse(res, GetRoomsFolderOutputJsonSchema)
  }

  private async handleMoveBatchItems(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = MoveBatchItemsInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const mo: core.MoveBatchItemsOptions = {
      // @ts-expect-error See the type above for the reason.
      folderIds: pr.data.folderIds,
      // @ts-expect-error See the type above for the reason.
      fileIds: pr.data.fileIds,
      // @ts-expect-error See the type above for the reason.
      destFolderId: pr.data.destFolderId,
      conflictResolveType: 2,
      deleteAfter: false,
    }

    const mr = await this.client.files.moveBatchItems(mo)
    if (mr.err) {
      return fromError(new Error("Moving batch items.", {cause: mr.err}))
    }

    const [md] = mr.v

    const rr = await this.resolver.resolve(...md)
    if (rr.err) {
      return fromError(new Error("Resolving move batch items operations.", {cause: rr.err}))
    }

    return fromString("Batch items moved.")
  }

  private async handleRenameFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = RenameFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const ro: core.RenameFolderOptions = {
      title: pr.data.title,
    }

    const rr = await this.client.files.renameFolder(pr.data.folderId, ro, pr.data.filters)
    if (rr.err) {
      return fromError(new Error("Renaming folder.", {cause: rr.err}))
    }

    const [, res] = rr.v

    return await fromResponse(res, RenameFolderOutputJsonSchema)
  }

  private async handleRunBuilderScript(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = RunBuilderScriptInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const ro: core.RunBuilderScriptOptions = {
      script: pr.data.script,
      folderId: pr.data.folderId,
      outputs: pr.data.outputs,
      argument: pr.data.argument,
    }

    const it = await this.fileOperationCaller.call(() => this.client.files.runBuilderScript(ro))

    for await (const _ of it) {
      // Wait for the operation to finish.
    }

    const rr = it.result()
    if (rr.err) {
      const h = builderErrorHint(rr.err)
      if (h) {
        return fromError(new Error("Running builder script.", {cause: new AggregateError([rr.err, new Error(h)])}))
      }
      return fromError(new Error("Running builder script.", {cause: rr.err}))
    }

    // The operation may end without a single status having been received.
    if (!rr.v) {
      return fromError(new Error("Builder script operation has no result."))
    }

    const files: unknown[] = []

    if (Array.isArray(rr.v.files)) {
      for (const f of rr.v.files) {
        files.push(pickFields(f, pr.data.filters.fields))
      }
    }

    return fromObject({files}, RunBuilderScriptOutputJsonSchema)
  }

  private async handleSetFormSpaceSecurity(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = SetFormSpaceSecurityInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const so: core.SetRoomSecurityOptions = {
      invitations: pr.data.invitations,
      notify: pr.data.notify,
      message: pr.data.message,
      culture: pr.data.culture,
    }

    const sr = await this.client.files.setRoomSecurity(pr.data.formSpaceId, so, pr.data.filters)
    if (sr.err) {
      return fromError(new Error("Setting form space security.", {cause: sr.err}))
    }

    const [, res] = sr.v

    return await fromResponse(res, SetFormSpaceSecurityOutputJsonSchema)
  }

  private async handleSetRoomSecurity(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = SetRoomSecurityInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const so: core.SetRoomSecurityOptions = {
      invitations: pr.data.invitations,
      notify: pr.data.notify,
      message: pr.data.message,
      culture: pr.data.culture,
    }

    const sr = await this.client.files.setRoomSecurity(pr.data.roomId, so, pr.data.filters)
    if (sr.err) {
      return fromError(new Error("Setting room security.", {cause: sr.err}))
    }

    const [, res] = sr.v

    return await fromResponse(res, SetRoomSecurityOutputJsonSchema)
  }

  private async handleUpdateFile(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = UpdateFileInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const uo: core.UpdateFileOptions = {
      title: pr.data.title,
    }

    const ur = await this.client.files.updateFile(pr.data.fileId, uo)
    if (ur.err) {
      return fromError(new Error("Updating file.", {cause: ur.err}))
    }

    const [, res] = ur.v

    return await fromResponse(res, UpdateFileOutputJsonSchema)
  }

  private async handleUpdateFormSpace(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = UpdateFormSpaceInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const uo: core.UpdateRoomOptions = {
      title: pr.data.title,
      saveFormAsXLSX: pr.data.saveFormAsXLSX,
    }

    const ur = await this.client.files.updateRoom(pr.data.formSpaceId, uo, pr.data.filters)
    if (ur.err) {
      return fromError(new Error("Updating form space.", {cause: ur.err}))
    }

    const [, res] = ur.v

    return await fromResponse(res, UpdateFormSpaceOutputJsonSchema)
  }

  private async handleUpdateRoom(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = UpdateRoomInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const uo: core.UpdateRoomOptions = {
      title: pr.data.title,
    }

    const ur = await this.client.files.updateRoom(pr.data.roomId, uo, pr.data.filters)
    if (ur.err) {
      return fromError(new Error("Updating room.", {cause: ur.err}))
    }

    const [, res] = ur.v

    return await fromResponse(res, UpdateRoomOutputJsonSchema)
  }

  private async handleUploadFile(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = UploadFileInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const fp = path.parse(pr.data.filename)

    if (!fp.ext) {
      return fromError(new Error("File extension is missing in the filename."))
    }

    const te = new TextEncoder()

    const buf = te.encode(pr.data.content)

    // Whether the folder already has a file with this name, which the portal
    // overwrites when it can. The check does not replace the characters that a
    // title cannot hold, so pass the name the portal stores the file under.
    let exists = false

    if (pr.data.overwrite) {
      const cr = await this.client.files.checkUpload(pr.data.parentId, {filesTitle: [portalFileTitle(pr.data.filename)]})
      if (cr.err) {
        return fromError(new Error("Checking upload conflicts.", {cause: cr.err}))
      }

      const [cd] = cr.v

      exists = cd.length !== 0
    }

    const so: core.CreateUploadSessionOptions = {
      fileName: pr.data.filename,
      fileSize: buf.length,
      createOn: new Date().toISOString(),
      // The portal saves the content as a new version of the file with the same
      // name only when createNewIfExist is false.
      createNewIfExist: !pr.data.overwrite,
    }

    const sr = await this.client.files.createUploadSession(pr.data.parentId, so)
    if (sr.err) {
      return fromError(new Error("Creating upload session.", {cause: sr.err}))
    }

    const [sd] = sr.v

    if (sd.id === undefined) {
      return fromError(new Error("Upload session ID is not defined."))
    }

    const ur = await this.uploader.upload(sd.id, buf)
    if (ur.err) {
      return fromError(new Error("Uploading file.", {cause: ur.err}))
    }

    const [ud, res] = ur.v

    const rs = await fromResponse(res)

    if (exists && !rs.isError) {
      // An overwritten file gets a new version, while a new file starts with
      // the first one. The portal does not overwrite a file that is locked,
      // open in the editor or that the user cannot edit, such as a file in a
      // knowledge base, and adds a second file with the same name instead.
      const up = UploadedFileSchema.safeParse(ud)
      if (up.success && up.data.version === 1) {
        const id = up.data.id === undefined ? "" : ` (file ${String(up.data.id)})`
        rs.content.push({
          type: "text",
          text: `The portal did not overwrite ${up.data.title ?? pr.data.filename} and added a new file${id} with the same name, so the folder now has two files with this name. The existing file may be locked, open in the editor, or the user may lack the rights to edit it; the files of a knowledge base cannot be edited at all. Delete the new file with delete_file if it is not needed.`,
        })
      }
    }

    return rs
  }

  //
  // AI rooms
  //

  private async handleCreateAiRoom(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = CreateAiRoomInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const co: core.CreateAiRoomOptions = {
      title: pr.data.title,
      roomType: pr.data.roomType,
      tags: pr.data.tags,
      color: pr.data.color,
    }

    const cr = await this.client.files.createAiRoom(co, pr.data.filters)
    if (cr.err) {
      return fromAiError("Creating AI room.", cr.err, {
        403: "The portal refused to create the room. A knowledge base can be created only while vectorization is enabled, and no AI room can be created while AI is turned off; get_ai_config shows both. Accounts of the User and Guest types cannot create AI rooms.",
      })
    }

    const [, res] = cr.v

    return await fromResponse(res, CreateAiRoomOutputJsonSchema)
  }

  private async handleDeleteAiRoom(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = DeleteAiRoomInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getRoomInfo(pr.data.roomId)
    if (gr.err) {
      return fromAiError("Getting room info.", gr.err, {403: aiForbiddenHint, 404: deletedRoomHint(pr.data.roomId)})
    }

    const [gd] = gr.v

    // Deleting a room is permanent, so do not let this tool delete the rooms
    // that are meant to be archived first.
    if (gd.roomType !== 10 && gd.roomType !== 11 && gd.roomType !== 12) {
      return fromError(new Error(`Room ${pr.data.roomId} is not an AI room. Archive it with archive_room instead.`))
    }

    const dr = await this.client.files.deleteRoom(pr.data.roomId, {deleteAfter: false})
    if (dr.err) {
      return fromAiError("Deleting AI room.", dr.err, {403: aiForbiddenHint, 404: deletedRoomHint(pr.data.roomId)})
    }

    const [dd] = dr.v

    const rr = await this.resolver.resolve(dd)
    if (rr.err) {
      return fromError(new Error("Resolving delete room operations.", {cause: rr.err}))
    }

    return fromString("Room deleted.")
  }

  private async handleGetAiConfig(): Promise<types.CallToolResult> {
    const gr = await this.client.ai.getConfig()
    if (gr.err) {
      return fromError(new Error("Getting AI config.", {cause: gr.err}))
    }

    const [gd] = gr.v

    const o: z.output<typeof GetAiConfigOutputSchema> = {
      aiReady: gd.aiReady ?? false,
      vectorizationEnabled: gd.vectorizationEnabled ?? false,
    }

    return fromObject(o, GetAiConfigOutputJsonSchema)
  }

  private async handleGetAiProfiles(): Promise<types.CallToolResult> {
    const gr = await this.client.ai.getProfiles()
    if (gr.err) {
      return fromAiError("Getting AI profiles.", gr.err, {403: aiForbiddenHint})
    }

    const [gd] = gr.v

    const o: z.output<typeof GetAiProfilesOutputSchema> = {
      profiles: [],
    }

    for (const p of gd) {
      const c = p.capabilities ?? 0

      // A profile without capabilities predates them and is treated as a chat
      // model, as the portal does when it sets the model of an agent.
      if (c !== 0 && (c & 0x1) === 0) {
        continue
      }

      o.profiles.push({
        id: p.id,
        name: p.name,
        providerType: p.providerType,
        modelId: p.modelId,
        tools: (c & 0x100) !== 0 || p.canUseTool === true,
        vision: (c & 0x80) !== 0,
      })
    }

    return fromObject(o, GetAiProfilesOutputJsonSchema)
  }

  private async handleGetAiAgentModel(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetAiAgentModelInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getAiProjectModel(pr.data.roomId)
    if (gr.err) {
      return fromAiError("Getting AI agent model.", gr.err, {403: aiForbiddenHint, 404: aiNotFoundHint})
    }

    const [gd, res] = gr.v

    const jr = await r.safeAsync(res.response.json.bind(res.response))
    if (jr.err) {
      return fromError(new Error("Parsing json response.", {cause: jr.err}))
    }

    const er = ResponseEnvelopeSchema.safeParse(jr.v)
    if (!er.success) {
      return fromError(new Error("Parsing response envelope.", {cause: er.error}))
    }

    // The portal omits profileId instead of returning null when the agent
    // uses the default model of the portal, so name the default explicitly.
    const o = {...er.data, response: {...gd, profileId: gd.profileId ?? null}}

    return fromObject(o, GetAiAgentModelOutputJsonSchema)
  }

  private async handleGetAiAgentSources(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetAiAgentSourcesInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getAiProjectSources(pr.data.roomId)
    if (gr.err) {
      return fromAiError("Getting AI agent sources.", gr.err, {403: aiForbiddenHint, 404: aiNotFoundHint})
    }

    const [, res] = gr.v

    return await fromResponse(res, GetAiAgentSourcesOutputJsonSchema)
  }

  private async handleGetAiRoomsFolder(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetAiRoomsFolderInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getAiRoomsFolder(pr.data.filters)
    if (gr.err) {
      return fromAiError("Getting AI rooms folder.", gr.err, {403: aiForbiddenHint})
    }

    const [, res] = gr.v

    return await fromResponse(res, GetAiRoomsFolderOutputJsonSchema)
  }

  private async handleGetAiSkills(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetAiSkillsInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getAiRoomSkills(pr.data.roomId)
    if (gr.err) {
      return fromAiError("Getting AI skills.", gr.err, {403: aiForbiddenHint, 404: aiNotFoundHint})
    }

    const [, res] = gr.v

    return await fromResponse(res, GetAiSkillsOutputJsonSchema)
  }

  private async handleGetAiSourceAgents(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = GetAiSourceAgentsInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const gr = await this.client.files.getAiRoomProjects(pr.data.roomId, pr.data.filters)
    if (gr.err) {
      return fromAiError("Getting AI source agents.", gr.err, {403: aiForbiddenHint, 404: aiNotFoundHint})
    }

    const [, res] = gr.v

    return await fromResponse(res, GetAiSourceAgentsOutputJsonSchema)
  }

  private async handleLinkAiAgentSources(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = AiAgentSourcesInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const lr = await this.client.files.linkAiProjectSources(pr.data.roomId, {roomIds: pr.data.roomIds})
    if (lr.err) {
      return fromAiError("Linking AI agent sources.", lr.err, {403: aiForbiddenHint, 404: aiNotFoundHint})
    }

    return fromString("Rooms linked.")
  }

  private async handleRetryVectorization(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = RetryVectorizationInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const sr = await this.client.ai.startVectorization({files: pr.data.fileIds})
    if (sr.err) {
      return fromAiError("Retrying vectorization.", sr.err, {
        403: "The user may not vectorize one of the files. Only room managers can, only for files of knowledge bases that have been queued for vectorization before and whose security.Vectorization is true, and only while vectorization is enabled, which get_ai_config shows.",
        404: "One of the files does not exist.",
      })
    }

    return fromString("Vectorization requested. Files that are already vectorized or being vectorized are skipped; check vectorizationStatus with get_file_info.")
  }

  private async handleSetAiAgentModel(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = SetAiAgentModelInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const ur = await this.client.files.updateAiProjectModel(pr.data.roomId, {profileId: pr.data.profileId})
    if (ur.err) {
      return fromAiError("Setting AI agent model.", ur.err, {
        400: "The profile does not exist or is not a chat model. Pick a profile from get_ai_profiles.",
        403: aiForbiddenHint,
        404: aiNotFoundHint,
      })
    }

    const [, res] = ur.v

    return await fromResponse(res, SetAiAgentModelOutputJsonSchema)
  }

  private async handleUnlinkAiAgentSources(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = AiAgentSourcesInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const ur = await this.client.files.unlinkAiProjectSources(pr.data.roomId, {roomIds: pr.data.roomIds})
    if (ur.err) {
      return fromAiError("Unlinking AI agent sources.", ur.err, {403: aiForbiddenHint, 404: aiNotFoundHint})
    }

    return fromString("Rooms unlinked.")
  }

  private async handlePrepareLocalUpload(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = PrepareLocalUploadInputSchema.safeParse(req.params.arguments ?? {})
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const cr = await this.localDirectory.create()
    if (cr.err) {
      return fromError(new Error("Preparing local upload.", {cause: cr.err}))
    }

    return fromObject(cr.v, PrepareLocalUploadOutputJsonSchema)
  }

  private async handleUploadLocalFile(req: types.CallToolRequest): Promise<types.CallToolResult> {
    const pr = UploadLocalFileInputSchema.safeParse(req.params.arguments)
    if (!pr.success) {
      return fromError(new Error("Parsing input.", {cause: pr.error}))
    }

    const fp = path.parse(pr.data.filename)

    if (!fp.ext) {
      return fromError(new Error("File extension is missing in the filename."))
    }

    const fr = await this.localDirectory.read(pr.data.fileId)
    if (fr.err) {
      return fromError(new Error("Reading local file.", {cause: fr.err}))
    }

    const so: core.CreateUploadSessionOptions = {
      fileName: pr.data.filename,
      fileSize: fr.v.data.length,
      createOn: new Date().toISOString(),
      createNewIfExist: true,
    }

    const sr = await this.client.files.createUploadSession(pr.data.parentId, so)
    if (sr.err) {
      return fromError(new Error("Creating upload session.", {cause: sr.err}))
    }

    const [sd] = sr.v

    if (sd.id === undefined) {
      return fromError(new Error("Upload session ID is not defined."))
    }

    const ur = await this.uploader.upload(sd.id, fr.v.data)
    if (ur.err) {
      return fromError(new Error("Uploading file.", {cause: ur.err}))
    }

    const [, res] = ur.v

    const c = await fromResponse(res)

    if (!c.isError) {
      const rr = await this.localDirectory.remove(fr.v)
      if (rr.err) {
        const t: types.TextContent = {
          type: "text",
          text: `The file was uploaded, but removing the local file failed: ${errors.format(rr.err)}`,
        }
        c.content.push(t)
      }
    }

    return c
  }
}

const localTools: string[] = ["prepare_local_upload", "upload_local_file"]

export class ErroredServer {
  private err: Error

  constructor(err: Error) {
    this.err = err
  }

  router(): mcp.Router {
    return {
      capabilities: {
        tools: {},
      },
      handlers: {
        "tools/call": this.handleCallTool.bind(this),
        "tools/list": this.handleListTools.bind(this),
      },
    }
  }

  private handleCallTool(): types.CallToolResult {
    return {
      content: [
        {
          type: "text",
          text: errors.format(this.err),
        },
      ],
      isError: true,
    }
  }

  private handleListTools(): types.ListToolsResult {
    return {
      tools: regularTools,
    }
  }
}

// Fields address nested values with dots, such as createdBy.displayName.
function pickFields(v: unknown, fields: string[]): unknown {
  if (typeof v !== "object" || v === null) {
    return v
  }

  const o: Record<string, unknown> = {}

  for (const f of fields) {
    const k = f.split(".")

    // Resolves the value before writing anything, so that a missing leaf does
    // not leave empty intermediate objects behind.
    let s: unknown = v
    let ok = true

    for (const p of k) {
      if (typeof s !== "object" || s === null || !(p in s)) {
        ok = false
        break
      }

      s = (s as Record<string, unknown>)[p]
    }

    if (!ok) {
      continue
    }

    let d = o

    for (const p of k.slice(0, -1)) {
      if (typeof d[p] !== "object" || d[p] === null) {
        d[p] = {}
      }

      d = d[p] as Record<string, unknown>
    }

    d[k[k.length - 1]] = s
  }

  return o
}

const builderTimeoutHint = "The script did not finish within the time the server waits for a file operation, so the server stopped waiting and terminated it; a terminated script saves no files. Make the script do less, or split the work across several scripts, then run it again."

const builderTerminateHint = "The server stopped waiting for the script but could not terminate it, so the script may still be running, may save files later and may keep the portal from running the next script until it ends. Wait a while and check the target folder for the saved files before running the script again."

// Document Builder reports no details on a failed script, only one of the
// codes from
// https://api.onlyoffice.com/docs/docs-api/additional-api/document-builder-api#possible-error-codes-and-their-description,
// which the portal puts at the end of the operation error as "error -3".
const builderErrorHints: Record<string, string> = {
  "-1": "Document Builder error -1 (unknown error): the script failed for a reason Document Builder does not report.",
  "-2": "Document Builder error -2 (generation timeout): the script ran too long. Make it do less, or split the work across several scripts.",
  "-3": "Document Builder error -3 (document generation error): the script threw. Document Builder reports neither the message nor the line, so the cause is one of: a syntax error, a call to a method that does not exist in this version of the Office JavaScript API, wrong arguments, or an explicit throw. Check every class and method the script uses with get_office_api_reference, fix the script and run it again; if the cause is still unclear, run a shorter part of the script to find the failing line.",
  "-4": "Document Builder error -4 (download error): the document opened with builder.OpenFile could not be downloaded. Check that the file ID is right and the file is accessible.",
  "-6": "Document Builder error -6 (result database error): a server-side failure unrelated to the script. Try again later.",
  "-8": "Document Builder error -8 (invalid token): the portal and ONLYOFFICE Docs are misconfigured, which no change to the script fixes. Tell the user to contact the portal administrator.",
}

function builderErrorHint(err: unknown): string | undefined {
  if (err instanceof DOMException && err.name === "TimeoutError") {
    return builderTimeoutHint
  }

  if (err instanceof AggregateError) {
    // A failed termination outweighs the reason the script was abandoned, whose
    // hint would claim the script saves nothing.
    for (const e of err.errors) {
      if (e instanceof Error && e.message === "Terminating operation") {
        return builderTerminateHint
      }
    }

    for (const e of err.errors) {
      const h = builderErrorHint(e)
      if (h) {
        return h
      }
    }
  }

  if (err instanceof Error) {
    const m = /\berror (-\d+)\)\s*$/.exec(err.message)
    if (m && Object.hasOwn(builderErrorHints, m[1])) {
      return builderErrorHints[m[1]]
    }

    return builderErrorHint(err.cause)
  }

  return
}

const aiForbiddenHint = "The portal refused the call. AI may be turned off on the portal, which get_ai_config shows, or the user may lack the rights for the room."

const aiNotFoundHint = "The room was not found, or it is not of the type the tool expects. Find the AI rooms with get_ai_rooms_folder."

// The tool checks the room type before deleting the room, so a 404 means that
// the room does not exist, such as when a former call has deleted it already.
function deletedRoomHint(id: number): string {
  return `Room ${id} was not found. It may have been deleted already, since a deletion is permanent, or the ID may be wrong. Find the AI rooms with get_ai_rooms_folder.`
}

// The AI service reports no details on most errors, only the status, so the
// hints explain what the status means for each tool.
function fromAiError(m: string, err: Error, hints: Partial<Record<number, string>>): types.CallToolResult {
  const s = responseStatus(err)
  const h = s === undefined ? undefined : hints[s]
  if (h) {
    return fromError(new Error(m, {cause: new AggregateError([err, new Error(h)])}))
  }
  return fromError(new Error(m, {cause: err}))
}

/**
 * Finds the HTTP status of the response that caused the error.
 */
function responseStatus(err: Error): number | undefined {
  let e: unknown = err
  while (e instanceof Error) {
    if (e instanceof core.ResponseError) {
      return e.response.response.status
    }
    e = e.cause
  }
  return undefined
}

const aiRoomTypeNames: Partial<Record<number, string>> = {
  10: "a skill set",
  11: "a knowledge base",
  12: "an agent",
}

function fromError(err: Error): types.CallToolResult {
  return {
    content: [
      {
        type: "text",
        text: errors.format(err),
      },
    ],
    isError: true,
  }
}

async function fromResponse(res: apiCore.Response, s?: z.core.JSONSchema.JSONSchema): Promise<types.CallToolResult> {
  const h = res.response.headers.get("Content-Type")
  if (h === null) {
    return fromError(new Error("Content-Type header is missing"))
  }

  if (h.startsWith("application/json")) {
    const j = await r.safeAsync(res.response.json.bind(res.response))
    if (j.err) {
      return fromError(new Error("Parsing json response", {cause: j.err}))
    }

    const t = r.safeSync(JSON.stringify, j.v, undefined, 2)
    if (t.err) {
      return fromError(new Error("Stringifying json value", {cause: t.err}))
    }

    const c: types.CallToolResult = {
      content: [
        {
          type: "text",
          text: t.v,
        },
      ],
    }

    if (s) {
      c.structuredContent = j.v
    }

    return c
  }

  if (h.startsWith("text/")) {
    const t = await r.safeAsync(res.response.text.bind(res.response))
    if (t.err) {
      return fromError(new Error("Parsing text response", {cause: t.err}))
    }

    const c: types.CallToolResult = {
      content: [
        {
          type: "text",
          text: t.v,
        },
      ],
    }

    return c
  }

  return fromError(new Error(`Content-Type ${h} is not supported`))
}

function fromObject(o: object, s?: z.core.JSONSchema.JSONSchema): types.CallToolResult {
  const t = r.safeSync(JSON.stringify, o, undefined, 2)
  if (t.err) {
    return fromError(new Error("Stringifying object value", {cause: t.err}))
  }

  const c: types.CallToolResult = {
    content: [
      {
        type: "text",
        text: t.v,
      },
    ],
  }

  if (s) {
    c.structuredContent = o as Record<string, unknown>
  }

  return c
}

function fromString(s: string): types.CallToolResult {
  return {
    content: [
      {
        type: "text",
        text: s,
      },
    ],
  }
}
